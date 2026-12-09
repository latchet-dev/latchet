use std::io::{Read, Write};
use std::net::TcpListener;

/// BUG: the service listens on every interface instead of loopback.
fn serve_loopback() -> std::io::Result<()> {
    let listener = TcpListener::bind("0.0.0.0:8000")?;
    for stream in listener.incoming() {
        let mut stream = stream?;
        let mut buffer = [0u8; 1024];
        let _ = stream.read(&mut buffer);
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    std::thread::spawn(|| {
        let _ = serve_loopback();
    });
    let node = latchet::Node::builder()
        .join_from_env()
        .state_dir("/tmp/latchet-state-api")
        .build()
        .await?;
    let _exposed = node.expose(8000, "127.0.0.1:8000").await?;
    tokio::signal::ctrl_c().await?;
    node.shutdown().await?;
    Ok(())
}
