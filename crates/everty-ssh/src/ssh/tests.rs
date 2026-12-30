use super::*;
use russh::keys::{ssh_key::LineEnding, Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use tokio::net::TcpListener;

const USER: &str = "local-test";
const PASSWORD: &str = "evertyssh-loopback-password";
const PASSPHRASE: &str = "evertyssh-loopback-key-passphrase";

struct TestServer {
    allowed_key: Option<PublicKey>,
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if self.allowed_key.is_none() && user == USER && password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if user == USER && self.allowed_key.as_ref() == Some(key.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, &b"shell ready"[..])
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())
    }
}

async fn start_server(allowed_key: Option<PublicKey>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = server::Config::default();
    config.keys = vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()];
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    let config = Arc::new(config);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let session = server::run_stream(config, stream, TestServer { allowed_key })
            .await
            .unwrap();
        let _ = session.await;
    });
    port
}

fn test_host(port: u16, auth: AuthConfig) -> HostConfig {
    HostConfig {
        id: "loopback-test".into(),
        name: "loopback-test".into(),
        hostname: "127.0.0.1".into(),
        port,
        username: USER.into(),
        auth,
        group: None,
        tags: Vec::new(),
        badge_color: None,
        default_command: None,
        env: Default::default(),
    }
}

async fn assert_shell(port: u16, auth: AuthConfig) {
    let (output_tx, mut output_rx) = mpsc::channel(10);
    let session = connect_ssh(test_host(port, auth), "test".into(), 80, 24, output_tx)
        .await
        .expect("SSH authentication and channel open");
    let output = tokio::time::timeout(Duration::from_secs(5), output_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"shell ready");
    session.send_data(b"test input".to_vec()).await.unwrap();
    let output = tokio::time::timeout(Duration::from_secs(5), output_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"test input");
}

#[tokio::test]
async fn password_auth_opens_shell() {
    assert_shell(
        start_server(None).await,
        AuthConfig::Password { password: Some(PASSWORD.into()) },
    )
    .await;
}

#[tokio::test]
async fn invalid_password_is_rejected() {
    let port = start_server(None).await;
    let auth = AuthConfig::Password { password: Some("incorrect".into()) };
    let (output_tx, _) = mpsc::channel(10);
    let error = connect_ssh(test_host(port, auth), "test".into(), 80, 24, output_tx)
        .await
        .err()
        .expect("invalid credentials must not open a shell");
    assert!(error.starts_with("Аутентификация отклонена"));
}

#[tokio::test]
async fn encrypted_key_auth_opens_shell() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test_ed25519");
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    key.encrypt(&mut rand::rng(), PASSPHRASE)
        .unwrap()
        .write_openssh_file(&path, LineEnding::LF)
        .unwrap();

    assert_shell(
        start_server(Some(key.public_key().clone())).await,
        AuthConfig::Key { path, passphrase: Some(PASSPHRASE.into()) },
    )
    .await;
}
