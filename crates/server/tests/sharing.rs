//! Sharing any file or folder: it moves into a space of its own, a link
//! keeps its place, and the chunk-copy route follows the same rules as
//! downloading and uploading again.

mod common;

use common::{TestDevice as Device, TestServer, now};
use sealstone_core::api;
use sealstone_core::client::{ClientError, Session, Transport};
use sealstone_core::fixed;
use sealstone_core::space::{NodeKind, Role};

const PW: &str = "copper lantern quietly orbits 77";

async fn user(srv: &TestServer, name: &str) -> (Device, Session) {
    let d = srv.device();
    let su = Session::signup(&d, srv.cfg.clone(), name, PW, None, "Laptop", now()).await.unwrap();
    (d, su.session)
}

fn hex(b: &[u8]) -> String {
    hex::encode(b)
}

fn status(r: sealstone_core::client::Result<Vec<u8>>) -> u16 {
    match r {
        Ok(_) => 200,
        Err(ClientError::Server { status, .. }) => status,
        Err(e) => panic!("unexpected {e:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_a_folder_in_place() {
    let srv = TestServer::start().await;
    let (sd, mut sara) = user(&srv, "sara").await;
    let (ad, mut ali) = user(&srv, "ali").await;
    srv.wait_witnessed().await;
    let mine = sara.personal_space;
    sara.sync_all(&sd).await.unwrap();

    // My files / Work / Reports / { q1.txt (2 versions), old.txt (trashed), Sub / deep.txt }
    let work = sara.new_folder(&sd, &mine, None, "Work").await.unwrap();
    let reports = sara.new_folder(&sd, &mine, Some(work), "Reports").await.unwrap();
    let q1 = sara.upload(&sd, &mine, Some(reports), "q1.txt", "text/plain", 1, b"first").await.unwrap();
    let enc = sara.begin_upload(6).unwrap();
    let mut enc = enc;
    sara.upload_chunk(&sd, &mine, &mut enc, b"second").await.unwrap();
    sara.finish_upload(&sd, &mine, Some(reports), "q1.txt", Some(q1), enc, "text/plain", 2).await.unwrap();
    let old = sara.upload(&sd, &mine, Some(reports), "old.txt", "text/plain", 1, b"deleted on purpose").await.unwrap();
    sara.trash(&sd, &mine, old).await.unwrap();
    let sub = sara.new_folder(&sd, &mine, Some(reports), "Sub").await.unwrap();
    sara.upload(&sd, &mine, Some(sub), "deep.txt", "text/plain", 1, b"deep").await.unwrap();

    let (sid, top) = sara.share_item(&sd, &mine, reports).await.unwrap();
    sara.share(&sd, &sid, "ali", Role::Viewer).await.unwrap();

    // In my files, a link sits where the folder was; the folder is gone.
    let v = sara.space(&mine).unwrap();
    assert!(!v.nodes.contains_key(&reports));
    let link = v.children(Some(work)).find(|n| !n.trashed).unwrap();
    assert_eq!(link.name, "Reports");
    assert_eq!(link.kind, NodeKind::Link { space: sid, node: top });
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    // The trashed file stayed behind, in my trash, at the top.
    let kept = v.children(None).find(|n| n.name == "old.txt").unwrap();
    assert!(kept.trashed);

    // The new space holds the folder, with both versions, and no trashed file.
    let s = sara.space(&sid).unwrap();
    assert_eq!(s.creator, Some(sara.account.sign_pk()));
    let roots: Vec<_> = s.children(None).collect();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].id, top);
    let names: Vec<String> = s.children(Some(top)).map(|n| n.name.clone()).collect();
    assert!(names.contains(&"q1.txt".to_string()) && names.contains(&"Sub".to_string()));
    assert!(!names.contains(&"old.txt".to_string()), "a trashed item must not be shared");
    let q1_new = s.children(Some(top)).find(|n| n.name == "q1.txt").unwrap();
    match &q1_new.kind {
        NodeKind::File(vs) => assert_eq!(vs.len(), 2),
        k => panic!("{k:?}"),
    }
    let q1_new = q1_new.id;

    // Ali reads it, from the space's own copy of the chunks.
    ali.sync_all(&ad).await.unwrap();
    let fv = ali.file_version(&sid, &q1_new, None).unwrap();
    let mut got = Vec::new();
    ali.download(&ad, &sid, &fv, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, b"second");
    // And the trashed file still opens for sara from her own space.
    let fv = sara.file_version(&mine, &kept.id.clone(), None).unwrap();
    let mut got = Vec::new();
    sara.download(&sd, &mine, &fv, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, b"deleted on purpose");

    // Sharing the link again, or something inside a shared folder, is refused.
    let link_id = sara.space(&mine).unwrap().children(Some(work)).find(|n| !n.trashed).unwrap().id;
    assert!(sara.share_item(&sd, &mine, link_id).await.is_err());
    assert!(sara.share_item(&sd, &sid, q1_new).await.is_err());
    // A folder holding a shared item can't be shared (no nesting yet).
    assert!(sara.share_item(&sd, &mine, work).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_a_single_file() {
    let srv = TestServer::start().await;
    let (sd, mut sara) = user(&srv, "sara").await;
    srv.wait_witnessed().await;
    let mine = sara.personal_space;
    sara.sync_all(&sd).await.unwrap();
    let big: Vec<u8> = (0..(5 << 20)).map(|i| (i % 251) as u8).collect();
    let f = sara.upload(&sd, &mine, None, "film.bin", "application/octet-stream", 1, &big).await.unwrap();
    let (sid, top) = sara.share_item(&sd, &mine, f).await.unwrap();
    let v = sara.space(&mine).unwrap();
    let link = v.children(None).find(|n| !n.trashed).unwrap();
    assert_eq!(link.kind, NodeKind::Link { space: sid, node: top });
    let fv = sara.file_version(&sid, &top, None).unwrap();
    let mut got = Vec::new();
    sara.download(&sd, &sid, &fv, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, big);
    // The personal copies of the chunks were deleted: nothing refers to them.
    for c in &fv.chunks {
        assert_eq!(status(sd.get(&format!("/spaces/{}/blobs/{}", hex(&mine), hex(&c.blob))).await), 404);
    }
}

/// POST /spaces/{id}/blobs/copy, called the wrong way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blob_copy_contract() {
    let srv = TestServer::start().await;
    let (sd, mut sara) = user(&srv, "sara").await;
    let (ad, ali) = user(&srv, "ali").await;
    let (md, _m) = user(&srv, "mallory").await;
    srv.wait_witnessed().await;
    let src = sara.create_space(&sd, "Source").await.unwrap();
    let f = sara.upload(&sd, &src, None, "a.txt", "text/plain", 1, b"secret").await.unwrap();
    let blob = sara.file_version(&src, &f, None).unwrap().chunks[0].blob;
    let dst = sara.create_space(&sd, "Dest").await.unwrap();
    let mine_ali = ali.personal_space;
    let req = |from: [u8; 32], blobs: Vec<[u8; 32]>| fixed::encode(&api::CopyBlobs { from, blobs: blobs.into_iter().map(api::Blob32).collect() });
    let path = |s: &[u8; 32]| format!("/spaces/{}/blobs/copy", hex(s));

    // Signed out: refused.
    assert_eq!(status(srv.device().post(&path(&dst), req(src, vec![blob])).await), 401);
    // A stranger can't copy out of a space they can't read, into their own.
    assert_eq!(status(md.post(&path(&mine_ali), req(src, vec![blob])).await), 404);
    // Ali can't write sara's space, or read hers.
    assert_eq!(status(ad.post(&path(&dst), req(src, vec![blob])).await), 404);
    assert_eq!(status(ad.post(&path(&mine_ali), req(src, vec![blob])).await), 404);
    // As a viewer of the source, ali may copy into her own space (she could
    // download and upload the same bytes anyway), but not into a space she only views.
    sara.share(&sd, &src, "ali", Role::Viewer).await.unwrap();
    sara.share(&sd, &dst, "ali", Role::Viewer).await.unwrap();
    assert_eq!(status(ad.post(&path(&dst), req(src, vec![blob])).await), 403);
    let r = ad.post(&path(&mine_ali), req(src, vec![blob])).await.unwrap();
    assert_eq!(fixed::decode::<api::CopyBlobsResult>(&r).unwrap().copied, 1);
    // Twice is fine and copies nothing.
    let r = ad.post(&path(&mine_ali), req(src, vec![blob])).await.unwrap();
    assert_eq!(fixed::decode::<api::CopyBlobsResult>(&r).unwrap().copied, 0);
    assert_eq!(status(ad.get(&format!("/spaces/{}/blobs/{}", hex(&mine_ali), hex(&blob))).await), 200);

    // A chunk that isn't in the source; the same space; empty and too many.
    assert_eq!(status(sd.post(&path(&dst), req(src, vec![[7; 32]])).await), 404);
    assert_eq!(status(sd.post(&path(&src), req(src, vec![blob])).await), 400);
    assert_eq!(status(sd.post(&path(&dst), req(src, vec![])).await), 400);
    assert_eq!(status(sd.post(&path(&dst), req(src, vec![blob; api::MAX_COPY_BLOBS + 1])).await), 400);
    // Garbage body.
    assert_eq!(status(sd.post(&path(&dst), b"junk".to_vec()).await), 400);
    // The owner copies; the copy is a separate object (deleting one keeps the other).
    let r = sd.post(&path(&dst), req(src, vec![blob])).await.unwrap();
    assert_eq!(fixed::decode::<api::CopyBlobsResult>(&r).unwrap().copied, 1);
    assert_eq!(status(sd.delete(&format!("/spaces/{}/blobs/{}", hex(&src), hex(&blob))).await), 200);
    assert_eq!(status(sd.get(&format!("/spaces/{}/blobs/{}", hex(&dst), hex(&blob))).await), 200);
    let _ = &mut sara;
}
