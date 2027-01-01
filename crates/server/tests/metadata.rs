//! What a copy of the database shows about files and times: blobs carry
//! only the padded size, and stored times are days, not hours.

mod common;

use common::{TestDevice as Device, TestServer, now};
use sealstone_core::client::Session;
use sealstone_core::content::{CHUNK_SIZE, padded_size};

const PW: &str = "copper lantern quietly orbits 77";

async fn user(srv: &TestServer, name: &str) -> (Device, Session) {
    let d = srv.device();
    let su = Session::signup(&d, srv.cfg.clone(), name, PW, None, "Laptop", now()).await.unwrap();
    (d, su.session)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn database_shows_padded_sizes_and_days_only() {
    let srv = TestServer::start().await;
    let (d, mut sara) = user(&srv, "sara").await;
    srv.wait_witnessed().await;
    let mine = sara.personal_space;
    sara.sync_all(&d).await.unwrap();

    // Two files of different sizes in one padded size: same blobs on the
    // server. A file just over a chunk gets no extra chunk count tell.
    let a = sara.upload(&d, &mine, None, "a.txt", "text/plain", 1, &vec![1u8; 5000]).await.unwrap();
    sara.upload(&d, &mine, None, "a much longer name.txt", "text/plain", 1, &vec![2u8; 5100]).await.unwrap();
    let big = CHUNK_SIZE + 10;
    sara.upload(&d, &mine, None, "big.bin", "application/octet-stream", 1, &vec![3u8; big]).await.unwrap();
    assert_eq!(padded_size(5000), padded_size(5100));

    let db = &srv.state.db;
    let sizes: Vec<(i64,)> = sqlx::query_as("SELECT size FROM blobs WHERE space_id = $1 ORDER BY size").bind(&mine[..]).fetch_all(db).await.unwrap();
    let small: Vec<i64> = sizes.iter().map(|s| s.0).filter(|&s| s < 10_000).collect();
    assert_eq!(small.len(), 2, "{sizes:?}");
    assert_eq!(small[0], small[1], "same padded size, same blob size: {sizes:?}");
    // The big file's blobs add up to its padded size (plus per-blob overhead).
    let per_blob = sealstone_core::crypto::NONCE_LEN + sealstone_core::crypto::TAG_LEN + 1;
    let big_blobs: Vec<i64> = sizes.iter().map(|s| s.0).filter(|&s| s >= 10_000).collect();
    assert_eq!(big_blobs.iter().sum::<i64>(), (padded_size(big as u64) as usize + big_blobs.len() * per_blob) as i64, "{sizes:?}");
    let total: i64 = sizes.iter().map(|s| s.0).sum();
    let used: (i64,) = sqlx::query_as("SELECT storage_used FROM accounts WHERE username = 'sara'").fetch_one(db).await.unwrap();
    assert!(used.0 >= total, "quota counts what is stored (blobs plus entries)");

    // Entries: the same length whatever the name.
    let lens: Vec<(i32,)> = sqlx::query_as("SELECT length(entry) FROM entries WHERE space_id = $1 ORDER BY seq").bind(&mine[..]).fetch_all(db).await.unwrap();
    let n = lens.len();
    assert_eq!(lens[n - 3].0, lens[n - 2].0, "entry length shows the name length: {lens:?}");

    // Stored times: whole UTC days.
    for (table, col) in [
        ("accounts", "created_at"),
        ("devices", "created_at"),
        ("devices", "last_seen_at"),
        ("spaces", "created_at"),
        ("space_members", "added_at"),
        ("blobs", "created_at"),
    ] {
        let q = format!("SELECT count(*) FROM {table} WHERE {col} <> date_trunc('day', {col}, 'UTC')");
        let (off,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(q)).fetch_one(db).await.unwrap();
        assert_eq!(off, 0, "{table}.{col} keeps more than the day");
    }
    for (table, col) in [("entries", "created_at"), ("tlog_checkpoints", "created_at"), ("tlog_witness_state", "updated_at")] {
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM information_schema.columns WHERE table_name = $1 AND column_name = $2")
            .bind(table)
            .bind(col)
            .fetch_one(db)
            .await
            .unwrap();
        assert_eq!(n, 0, "{table}.{col} should be gone");
    }
    let (cps,): (i64,) = sqlx::query_as("SELECT count(*) FROM tlog_checkpoints").fetch_one(db).await.unwrap();
    assert!(cps <= 2, "old checkpoints (with exact cosignature times) are not kept: {cps}");

    // And the files open.
    let v = sara.file_version(&mine, &a, None).unwrap();
    let mut got = Vec::new();
    sara.download(&d, &mine, &v, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, vec![1u8; 5000]);
}
