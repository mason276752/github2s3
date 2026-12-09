//! Git smart HTTP transport: protocol v2 for `git-upload-pack`, v0 for
//! `git-receive-pack`. TLS is done by the host runtime, so unlike SSH no key
//! exchange, signature or cipher runs in wasm: the only per-byte work left
//! is the pack itself.

use super::pktline::FLUSH;
use super::GitIo;
use crate::error::Result;
use crate::platform::{HttpExchange, HttpHead, Platform};
use crate::{bail, err};

pub const USER_AGENT: &str = concat!("github2s3/", env!("CARGO_PKG_VERSION"));

/// `Authorization` value for a GitHub token on git HTTP endpoints.
pub fn basic_token(token: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"))
    )
}

/// Map an HTTP status from the git host to an error kind. Without
/// credentials, GitHub answers 401 for private and missing repositories alike.
pub fn check_status(head: &HttpHead, authenticated: bool) -> Result<()> {
    match head.status {
        200..=299 => Ok(()),
        401 if !authenticated => Err(err!(
            RepoNotFound,
            "repository not found or not public (HTTP 401)"
        )),
        401 | 403 => Err(err!(Auth, "git host denied access (HTTP {})", head.status)),
        404 => Err(err!(RepoNotFound, "repository not found (HTTP 404)")),
        408 | 429 | 500..=599 => Err(err!(Io, "git host returned HTTP {}", head.status)),
        s => Err(err!(Protocol, "unexpected HTTP status {s} from git host")),
    }
}

/// One repository's smart HTTP endpoint.
pub struct Endpoint {
    /// e.g. `https://github.com/owner/repo.git`
    pub base: String,
    /// `Authorization` header value, if any.
    pub auth: Option<String>,
}

impl Endpoint {
    fn headers(&self, service: &str) -> Vec<(String, String)> {
        let mut h = vec![("user-agent".to_string(), USER_AGENT.to_string())];
        if service == "git-upload-pack" {
            h.push(("git-protocol".into(), "version=2".into()));
        }
        if let Some(a) = &self.auth {
            h.push(("authorization".into(), a.clone()));
        }
        h
    }

    /// `GET info/refs`: the service's advertisement, without the
    /// `# service=...` preamble that only HTTP adds.
    pub async fn advertisement<P: Platform>(&self, p: &P, service: &str) -> Result<Vec<u8>> {
        let url = format!("{}/info/refs?service={service}", self.base);
        let mut ex = p.http("GET", &url, &self.headers(service), false).await?;
        let head = ex.response().await?;
        check_status(&head, self.auth.is_some())?;
        let ct = head.header("content-type").unwrap_or("");
        if !ct.starts_with(&format!("application/x-{service}-advertisement")) {
            bail!(
                Protocol,
                "{} is not a smart git HTTP endpoint (content-type '{ct}')",
                self.base
            );
        }
        let mut body = Vec::new();
        while let Some(c) = ex.chunk().await? {
            body.extend_from_slice(&c);
        }
        Ok(strip_service_preamble(body))
    }

    /// A [`GitIo`] that first yields `preload` (an advertisement), then sends
    /// each request to `POST <base>/<service>`.
    pub fn rpc<'p, P: Platform>(&self, p: &'p P, service: &str, preload: Vec<u8>) -> HttpIo<'p, P> {
        let mut headers = self.headers(service);
        headers.push((
            "content-type".into(),
            format!("application/x-{service}-request"),
        ));
        headers.push(("accept".into(), format!("application/x-{service}-result")));
        HttpIo {
            p,
            url: format!("{}/{service}", self.base),
            headers,
            authenticated: self.auth.is_some(),
            ex: None,
            sending: false,
            buf: preload,
            pos: 0,
        }
    }
}

/// HTTP advertisements start with `# service=<name>\n` and a flush packet.
fn strip_service_preamble(body: Vec<u8>) -> Vec<u8> {
    let len = body
        .get(..4)
        .and_then(|h| std::str::from_utf8(h).ok())
        .and_then(|h| usize::from_str_radix(h, 16).ok());
    if let Some(n) = len {
        if n > 4
            && body.len() >= n + 4
            && body[4..n].starts_with(b"# service=")
            && &body[n..n + 4] == FLUSH
        {
            return body[n + 4..].to_vec();
        }
    }
    body
}

/// [`GitIo`] over stateless HTTP RPC: the first write after a response
/// starts a new POST whose body is streamed as it is written; the first read
/// ends the body and waits for the response.
pub struct HttpIo<'p, P: Platform> {
    p: &'p P,
    url: String,
    headers: Vec<(String, String)>,
    authenticated: bool,
    ex: Option<P::Http>,
    sending: bool,
    buf: Vec<u8>,
    pos: usize,
}

impl<P: Platform> GitIo for HttpIo<'_, P> {
    async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if !self.sending {
            // Whatever is left of the previous response is not needed.
            self.ex = Some(self.p.http("POST", &self.url, &self.headers, true).await?);
            self.sending = true;
            self.buf.clear();
            self.pos = 0;
        }
        self.ex.as_mut().unwrap().send(data).await
    }

    async fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        if self.sending {
            self.sending = false;
            let head = self.ex.as_mut().unwrap().response().await?;
            check_status(&head, self.authenticated)?;
        }
        let mut filled = 0;
        while filled < out.len() {
            if self.pos < self.buf.len() {
                let n = (self.buf.len() - self.pos).min(out.len() - filled);
                out[filled..filled + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                filled += n;
                continue;
            }
            let next = match self.ex.as_mut() {
                Some(ex) => ex.chunk().await?,
                None => None,
            };
            match next {
                Some(c) => {
                    self.buf = c;
                    self.pos = 0;
                }
                None => bail!(Protocol, "unexpected end of the git HTTP response"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preamble() {
        let mut adv = b"001e# service=git-upload-pack\n0000".to_vec();
        adv.extend_from_slice(b"000eversion 2\n0000");
        assert_eq!(strip_service_preamble(adv), b"000eversion 2\n0000");
        // Without a preamble the body is returned unchanged.
        assert_eq!(strip_service_preamble(b"0000".to_vec()), b"0000");
    }

    #[test]
    fn statuses() {
        let h = |status| HttpHead {
            status,
            headers: vec![],
        };
        use crate::error::ErrorKind::*;
        assert!(check_status(&h(200), false).is_ok());
        assert_eq!(check_status(&h(401), false).unwrap_err().kind, RepoNotFound);
        assert_eq!(check_status(&h(401), true).unwrap_err().kind, Auth);
        assert_eq!(check_status(&h(503), true).unwrap_err().kind, Io);
        assert_eq!(
            basic_token("abc"),
            "Basic eC1hY2Nlc3MtdG9rZW46YWJj" // x-access-token:abc
        );
    }
}
