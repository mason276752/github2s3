//! Native probe for the SSH + git client.
//!
//!   cargo run --example probe -- <host> <port> <key-file> [repo-path] [cipher] [hostkey-alg]
//!
//! Performs the SSH handshake (and, with a repo path, `ls-refs`). Without a
//! key that the server accepts it stops at authentication, which still
//! exercises key exchange, host key verification and the encrypted transport.

use github2s3::ssh::{ClientConfig, Session};
use tokio::net::TcpStream;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (host, port, key_file) = (&args[1], args[2].parse::<u16>().unwrap(), &args[3]);
    let key = github2s3::ssh::keys::parse_private_key(&std::fs::read_to_string(key_file).unwrap())
        .unwrap();
    let user = std::env::var("PROBE_USER").unwrap_or_else(|_| "git".into());
    let mut cc = ClientConfig::new(
        &user,
        if host.contains("github.com") {
            github2s3::ssh::GITHUB_FINGERPRINTS
                .iter()
                .map(|s| s.to_string())
                .collect()
        } else {
            vec![]
        },
    );
    if let Some(c) = args.get(5).filter(|s| !s.is_empty()) {
        cc.ciphers = github2s3::ssh::cipher::SUPPORTED
            .iter()
            .copied()
            .filter(|x| x == c)
            .collect();
    }
    if let Some(h) = args.get(6) {
        cc.hostkey_algs = github2s3::ssh::HOSTKEY_ALGS
            .iter()
            .copied()
            .filter(|x| x == h)
            .collect();
    }
    let stream = TcpStream::connect((host.as_str(), port)).await.unwrap();
    match Session::connect(stream, &cc, &key).await {
        Ok(mut s) => {
            println!(
                "authenticated; host key {} via {:?}",
                s.host_fingerprint, s.negotiated
            );
            if let Some(path) = args.get(4).filter(|s| !s.is_empty()) {
                let ch = s
                    .exec(
                        &format!("git-upload-pack '{path}'"),
                        &[("GIT_PROTOCOL", "version=2")],
                    )
                    .await
                    .unwrap();
                let mut up = github2s3::git::protocol::UploadPack::handshake(ch)
                    .await
                    .unwrap();
                for r in up.ls_refs(&["HEAD", "refs/"]).await.unwrap() {
                    println!("{:?} {} {:?}", r.oid, r.name, r.symref_target);
                }
                up.io.close().await.unwrap();
            }
            if let (Some(path), Ok(_)) = (args.get(4), std::env::var("PROBE_PIPELINE")) {
                // Pipelined exec + ls-refs on a pre-opened channel.
                let caps = {
                    let ch = s
                        .exec(
                            &format!("git-upload-pack '{path}'"),
                            &[("GIT_PROTOCOL", "version=2")],
                        )
                        .await
                        .unwrap();
                    let up = github2s3::git::protocol::UploadPack::handshake(ch)
                        .await
                        .unwrap();
                    up.caps
                };
                let req = github2s3::git::protocol::UploadPack::resume((), caps)
                    .ls_refs_request(&["HEAD"])
                    .unwrap();
                let id = s.open_channel().await.unwrap();
                eprintln!("opened {id}");
                s.exec_pipelined(
                    id,
                    &format!("git-upload-pack '{path}'"),
                    &[("GIT_PROTOCOL", "version=2")],
                    &req,
                )
                .await
                .unwrap();
                eprintln!("exec sent");
                let mut up = github2s3::git::protocol::UploadPack::handshake(s.channel(id))
                    .await
                    .unwrap();
                eprintln!("caps read");
                println!("pipelined: {:?}", up.read_ls_refs().await.map(|r| r.len()));
            }
            s.disconnect().await;
        }
        Err(e) => println!("result: {e}"),
    }
}
