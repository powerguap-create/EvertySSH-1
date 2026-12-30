use std::sync::Arc;
use std::time::Duration;
use russh::client::{self, Handler};
use russh::keys::agent::{client::AgentClient, AgentIdentity};
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use tokio::sync::mpsc;

use crate::config::{AuthConfig, HostConfig};

fn format_ssh_error(addr: &str, raw: &str) -> String {
    let lower = raw.to_lowercase();
    if raw.contains("10061") || lower.contains("connection refused") {
        format!("В соединении отказано ({addr}): порт закрыт или служба SSH не запущена")
    } else if raw.contains("10060") || lower.contains("timed out") || lower.contains("timeout") {
        format!("Превышено время ожидания ответа от {addr}: сервер недоступен или заблокирован брандмауэром")
    } else if raw.contains("10065") || lower.contains("no route") {
        format!("Хост {addr} недостижим: нет сетевого маршрута к хосту")
    } else if lower.contains("lookup") || lower.contains("dns") || lower.contains("getaddrinfo") {
        format!("Не удалось разрешить имя хоста {addr}: проверьте правильность доменного адреса")
    } else {
        format!("Не удалось подключиться к {addr}: {raw}")
    }
}

pub struct SshClientHandler;

impl Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Accept host key (in future: verify against ~/.ssh/known_hosts)
        Ok(true)
    }
}

pub struct SshSessionHandle {
    pub session_id: String,
    pub host: HostConfig,
    pub input_tx: mpsc::Sender<Vec<u8>>,
    pub resize_tx: mpsc::Sender<(u32, u32)>,
    pub is_connected: Arc<parking_lot::RwLock<bool>>,
}

impl SshSessionHandle {
    pub async fn send_data(&self, data: Vec<u8>) -> Result<(), String> {
        self.input_tx
            .send(data)
            .await
            .map_err(|e| format!("Failed to send data to SSH channel: {e}"))
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), String> {
        self.resize_tx
            .send((cols, rows))
            .await
            .map_err(|e| format!("Failed to send resize to SSH channel: {e}"))
    }
}

pub async fn connect_ssh(
    host: HostConfig,
    session_id: String,
    initial_cols: u32,
    initial_rows: u32,
    output_tx: mpsc::Sender<Vec<u8>>,
) -> Result<SshSessionHandle, String> {
    let config = Arc::new(client::Config::default());
    let addr = format!("{}:{}", host.hostname, host.port);

    // 1. TCP Connection with 7s timeout
    let connect_fut = client::connect(config, &addr, SshClientHandler);
    let mut session = match tokio::time::timeout(Duration::from_secs(7), connect_fut).await {
        Ok(res) => res.map_err(|e| format_ssh_error(&addr, &e.to_string()))?,
        Err(_) => {
            return Err(format!(
                "Таймаут подключения к {addr} (превышено 7 сек). Сервер недоступен или блокирует порт {}.",
                host.port
            ))
        }
    };

    // 2. Authentication with 7s timeout
    let auth_fut = async {
        match &host.auth {
            AuthConfig::Password { password } => {
                if let Some(pwd) = password {
                    session
                        .authenticate_password(&host.username, pwd)
                        .await
                        .map(|result| result.success())
                        .map_err(|e| format!("Ошибка проверки пароля: {e}"))
                } else {
                    Err("Требуется пароль, но он не указан в настройках сервера".into())
                }
            }
            AuthConfig::Key { path, passphrase } => {
                let key = load_secret_key(path, passphrase.as_deref())
                    .map_err(|e| format!("Не удалось прочитать приватный ключ {}: {e}", path.display()))?;
                let rsa_hash = session.best_supported_rsa_hash().await
                    .map_err(|e| format!("Ошибка согласования алгоритма подписи RSA: {e}"))?
                    .flatten();

                session
                    .authenticate_publickey(
                        &host.username,
                        PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash),
                    )
                    .await
                    .map(|result| result.success())
                    .map_err(|e| format!("Ошибка проверки SSH ключа: {e}"))
            }
            AuthConfig::Agent => {
                #[cfg(windows)]
                let agent = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await;
                #[cfg(unix)]
                let agent = AgentClient::connect_env().await;
                let mut agent = agent
                    .map_err(|e| format!("Не удалось подключиться к SSH Agent: {e}"))?;

                let identities = agent
                    .request_identities()
                    .await
                    .map_err(|e| format!("Ошибка чтения ключей из SSH Agent: {e}"))?;

                let rsa_hash = session.best_supported_rsa_hash().await
                    .map_err(|e| format!("Ошибка согласования алгоритма подписи RSA: {e}"))?
                    .flatten();
                for identity in identities {
                    let result = match identity {
                        AgentIdentity::PublicKey { key, .. } => {
                            session.authenticate_publickey_with(&host.username, key, rsa_hash, &mut agent).await
                        }
                        AgentIdentity::Certificate { certificate, .. } => {
                            session.authenticate_certificate_with(&host.username, certificate, rsa_hash, &mut agent).await
                        }
                    };
                    if result.is_ok_and(|auth| auth.success()) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    };

    let auth_success = match tokio::time::timeout(Duration::from_secs(7), auth_fut).await {
        Ok(res) => res?,
        Err(_) => {
            return Err(format!(
                "Таймаут аутентификации пользователя '{}' на сервере {addr} (превышено 7 сек)",
                host.username
            ))
        }
    };

    if !auth_success {
        return Err(format!(
            "Аутентификация отклонена сервером: неверный логин/пароль или ключ не принят (пользователь '{}' на {})",
            host.username, addr
        ));
    }

    // 3. Open session channel + PTY + Shell with 5s timeout
    let channel_fut = async {
        let channel = session
            .channel_open_session()
            .await
            .map_err(|e| format!("Не удалось открыть SSH канал сессии: {e}"))?;

        channel
            .request_pty(
                false,
                "xterm-256color",
                initial_cols,
                initial_rows,
                0,
                0,
                &[],
            )
            .await
            .map_err(|e| format!("Не удалось запросить PTY: {e}"))?;

        channel
            .request_shell(true)
            .await
            .map_err(|e| format!("Не удалось запустить shell оболочку: {e}"))?;

        Ok::<_, String>(channel)
    };

    let mut channel = match tokio::time::timeout(Duration::from_secs(5), channel_fut).await {
        Ok(res) => res?,
        Err(_) => return Err(format!("Таймаут запуска оболочки на сервере {addr} (превышено 5 сек)")),
    };

    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(128);
    let (resize_tx, mut resize_rx) = mpsc::channel::<(u32, u32)>(16);
    let is_connected = Arc::new(parking_lot::RwLock::new(true));
    let is_connected_clone = is_connected.clone();

    // Spawn async background runner for this session
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(data) = input_rx.recv() => {
                    if channel.data(&data[..]).await.is_err() {
                        break;
                    }
                }
                Some((cols, rows)) = resize_rx.recv() => {
                    let _ = channel.window_change(cols, rows, 0, 0).await;
                }
                msg = channel.wait() => {
                    match msg {
                        Some(russh::ChannelMsg::Data { ref data }) => {
                            if output_tx.send(data.to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Some(russh::ChannelMsg::ExtendedData { ref data, .. }) => {
                            if output_tx.send(data.to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Some(russh::ChannelMsg::Close) | None => {
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        *is_connected_clone.write() = false;
        let _ = channel.close().await;
    });

    Ok(SshSessionHandle {
        session_id,
        host,
        input_tx,
        resize_tx,
        is_connected,
    })
}

#[cfg(test)]
mod tests;
