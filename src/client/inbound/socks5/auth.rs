use super::Reject;
use crate::client::config::Socks5AuthConfig;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const NO_AUTH: u8 = 0;
const USER_PASSWORD: u8 = 2;

/// Compare both length-prefixed RFC 1929 fields, including padding, on every attempt.
fn field(value: &[u8]) -> [u8; 256] {
    let mut data = [0; 256];
    data[0] = value.len() as u8;
    data[1..][..value.len()].copy_from_slice(value);
    data
}

async fn read_field(stream: &mut TcpStream) -> std::io::Result<[u8; 256]> {
    let mut data = [0; 256];
    let len = stream.read_u8().await?;
    data[0] = len;
    stream.read_exact(&mut data[1..][..len as usize]).await?;
    Ok(data)
}

pub(super) async fn negotiate(
    stream: &mut TcpStream,
    auth: Option<&Socks5AuthConfig>,
) -> Result<(), Reject> {
    if stream.read_u8().await? != 5 {
        return Err(Reject::InvalidRequest);
    }
    let count = stream.read_u8().await? as usize;
    let mut methods = [0; 255];
    stream.read_exact(&mut methods[..count]).await?;
    let required = if auth.is_some() {
        USER_PASSWORD
    } else {
        NO_AUTH
    };
    if !methods[..count].contains(&required) {
        stream.write_all(&[5, 0xff]).await?;
        return Err(Reject::NoMethod);
    }
    stream.write_all(&[5, required]).await?;
    if let Some(auth) = auth {
        if stream.read_u8().await? != 1 {
            stream.write_all(&[1, 1]).await?;
            return Err(Reject::AuthFailed);
        }
        let username = read_field(stream).await?;
        let password = read_field(stream).await?;
        let valid = username.ct_eq(&field(auth.username.as_bytes()))
            & password.ct_eq(&field(auth.password.as_bytes()));
        if !bool::from(valid) {
            stream.write_all(&[1, 1]).await?;
            return Err(Reject::AuthFailed);
        }
        stream.write_all(&[1, 0]).await?;
    }
    Ok(())
}
