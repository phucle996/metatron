use metatron_sdk::{JobPriority, MetatronClient, QEnqueueReq};

fn main() -> metatron_sdk::Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:7432".to_owned());
    let mut client = MetatronClient::connect(&addr)?;
    let auth = client.auth(0, "root", "secret")?;
    println!("authenticated ns={} perms=0x{:x}", auth.ns_id, auth.perms);

    client.ping()?;
    client.set(b"greeting", b"hello-metatron", 60_000, false)?;
    let val = client.get(b"greeting")?;
    println!("get => {:?}", val.as_deref().map(String::from_utf8_lossy));

    let enq = client.q_enqueue(&QEnqueueReq {
        queue: "default".into(),
        dedup_key: None,
        priority: JobPriority::Normal,
        delay_ms: 0,
        max_retries: 3,
        payload: b"job-payload".to_vec(),
    })?;
    println!("enqueued job_id={}", enq.job_id);
    Ok(())
}
