use std::io::{Read, Write};
use std::net::TcpListener;

/// Serves one tiny HTTP response per connection on loopback.
fn serve_loopback() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8000")?;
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
    // The application keeps serving on loopback; the node publishes the port.
    std::thread::spawn(|| {
        if let Err(error) = serve_loopback() {
            eprintln!("api: {error}");
        }
    });

    let node = latchet::Node::builder()
        .join_from_env()
        .state_dir("/tmp/latchet-state-api")
        .name("api")
        .build()
        .await?;
    let _exposed = node.expose(8000, "127.0.0.1:8000").await?;

    tokio::signal::ctrl_c().await?;
    node.shutdown().await?;
    Ok(())
}
