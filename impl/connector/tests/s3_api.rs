//! API compatible S3 (`protocols.api-s3`) : correspondance clé ↔ fichier,
//! écriture d'un coup, listage, envoi en parties, requêtes signées.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use hmac::{Hmac, Mac};
use s3m_connector::drive::*;
use s3m_connector::fs::BlockHash;
use s3m_connector::s3_api::{multipart_etag, public_address, serve, AccessKey, Facade, Right, Scope, Settings, Validity};
use s3m_connector::s3_store::*;
use s3m_connector::s3_tls::{nearby, Authority, Remote};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;

#[derive(Default)]
struct MemNode {
    blocks: Mutex<HashMap<BlockHash, Vec<u8>>>,
    root: Mutex<BlockHash>,
    down: std::sync::atomic::AtomicBool,
}

impl BlockIo for MemNode {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        if self.down.load(Ordering::SeqCst) {
            return None;
        }
        self.blocks.lock().unwrap().get(h).cloned()
    }
    fn put(&self, h: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        self.blocks.lock().unwrap().insert(*h, frame);
        Ok(())
    }
    fn commit(&self, base: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String> {
        let mut r = self.root.lock().unwrap();
        if *r != *base {
            return Ok(Some(*r));
        }
        *r = *new;
        Ok(None)
    }
}

struct Bench {
    node: Arc<MemNode>,
    drive: Arc<Mutex<Drive>>,
    store: Arc<Store>,
    dir: PathBuf,
    now: Arc<AtomicU64>,
}

fn bench(name: &str) -> Bench {
    let dir = std::env::temp_dir().join(format!("p2p-s3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let node = Arc::new(MemNode::default());
    let now = Arc::new(AtomicU64::new(1_000_000));
    let t = now.clone();
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(move || t.load(Ordering::SeqCst));
    let drive = Arc::new(Mutex::new(Drive::open(node.clone(), [9; 32], dir.join("espace"), clock.clone()).unwrap()));
    let store = Arc::new(Store::open(drive.clone(), dir.join("api-s3"), Box::new(|_, _| {}), clock).unwrap());
    store.create_bucket("sauve").unwrap();
    Bench { node, drive, store, dir, now }
}

impl Bench {
    fn put(&self, key: &str, data: &[u8]) -> Result<Object, StoreError> {
        self.put_if(key, data, Attrs { etag: md5_hex(data), ..Default::default() }, &[])
    }
    fn put_if(&self, key: &str, data: &[u8], a: Attrs, c: &[Condition]) -> Result<Object, StoreError> {
        let f = self.store.staging().unwrap();
        std::fs::write(&f, data).unwrap();
        self.store.place("sauve", key, &f, a, c)
    }
    fn get(&self, key: &str) -> Vec<u8> {
        let o = self.store.head("sauve", key).unwrap();
        self.store.read("sauve", &o, 0, o.size as usize).unwrap()
    }
    fn keys(&self, prefix: &str, delimiter: Option<&str>, max: usize) -> (Vec<String>, Vec<String>, usize) {
        let mut q = Query { prefix: prefix.into(), delimiter: delimiter.map(Into::into), after: String::new(), max };
        let (mut k, mut p, mut pages) = (vec![], vec![], 0);
        loop {
            let g = self.store.list("sauve", &q).unwrap();
            assert!(g.objects.len() + g.prefixes.len() <= max);
            k.extend(g.objects.into_iter().map(|o| o.key));
            p.extend(g.prefixes);
            pages += 1;
            match g.next {
                Some(n) => q.after = n,
                None => return (k, p, pages),
            }
        }
    }
}

#[test]
fn an_object_is_an_ordinary_file_of_the_space() {
    let b = bench("fichier");
    let o = b.put("docs/a.txt", b"bonjour").unwrap();
    assert_eq!((o.size, o.attrs.etag.as_str()), (7, md5_hex(b"bonjour").as_str()));
    assert_eq!(b.drive.lock().unwrap().read("/S3/sauve/docs/a.txt", 0, 100).unwrap(), b"bonjour");
    b.drive.lock().unwrap().sync().unwrap();
    // Relu depuis le Nœud, ETag gardé après la synchronisation.
    b.drive.lock().unwrap().clear_cache();
    assert_eq!(b.get("docs/a.txt"), b"bonjour");
    assert_eq!(b.store.head("sauve", "docs/a.txt").unwrap(), o);
    // Écrit par une autre voie : présenté, ETag qui ne passe pas pour un MD5.
    {
        let mut d = b.drive.lock().unwrap();
        d.create("/S3/sauve/ailleurs", false).unwrap();
        d.write("/S3/sauve/ailleurs", 0, b"x").unwrap();
        b.now.fetch_add(5, Ordering::SeqCst);
        d.write("/S3/sauve/docs/a.txt", 0, b"BONJOUR").unwrap();
    }
    for k in ["ailleurs", "docs/a.txt"] {
        assert!(b.store.head("sauve", k).unwrap().attrs.etag.ends_with("-1"), "{k}");
    }
    // Remplacé pendant une lecture : erreur, pas de mélange.
    assert!(matches!(b.store.read("sauve", &o, 0, 3), Err(StoreError::Unavailable(_))));
    // Suppression : dossiers vides retirés, bucket gardé, absent sans erreur.
    b.store.delete("sauve", "docs/a.txt").unwrap();
    b.store.delete("sauve", "docs/a.txt").unwrap();
    assert!(b.drive.lock().unwrap().stat("/S3/sauve/docs").unwrap().is_none());
    assert!(matches!(b.store.delete_bucket("sauve"), Err(StoreError::BucketNotEmpty)));
    b.store.delete("sauve", "ailleurs").unwrap();
    b.store.delete_bucket("sauve").unwrap();
    assert!(matches!(b.store.head("sauve", "ailleurs"), Err(StoreError::NoBucket)));
}

#[test]
fn impossible_keys_are_refused_and_nothing_else_is_reachable() {
    let b = bench("cles");
    b.drive.lock().unwrap().create("/secret.txt", false).unwrap();
    b.put("a", b"1").unwrap();
    b.put("d/x", b"1").unwrap();
    for k in ["", "/a", "a//b", "../secret.txt", "d/../../../secret.txt", "./a", "a/b", "d", "nul\0", &"n".repeat(256)] {
        assert!(matches!(b.put(k, b"2"), Err(StoreError::BadKey(_))), "{k:?}");
        assert!(b.store.head("sauve", k).is_err(), "{k:?}");
    }
    assert_eq!((b.get("a"), b.get("d/x")), (b"1".to_vec(), b"1".to_vec()));
    assert!(matches!(b.store.head("..", "secret.txt"), Err(StoreError::BadKey(_) | StoreError::NoBucket)));
    for n in ["..", "ab", "Majuscule", "a/b", "192.168.0.1", "-ab", "a..b"] {
        assert!(b.store.create_bucket(n).is_err(), "{n}");
    }
    // `d/` n'est pas un objet tant qu'il a du contenu.
    b.store.delete("sauve", "d/").unwrap();
    assert_eq!(b.get("d/x"), b"1");
    b.put("vide/", b"").unwrap();
    assert!(b.put("plein/", b"x").is_err());
    assert_eq!(b.keys("", None, 10).0, ["a", "d/x", "vide/"]);
    b.store.delete("sauve", "vide/").unwrap();
    assert_eq!(b.keys("", None, 10).0, ["a", "d/x"]);
}

#[test]
fn listing_follows_key_order_page_after_page() {
    let b = bench("liste");
    let mut all: Vec<String> = ["a-b", "a/1", "a/2/x", "a/2/y", "a0", "b", "é/ü", "z/z"].map(String::from).to_vec();
    all.extend((0..23).map(|i| format!("data/{:02x}/{i}", i % 5)));
    for k in &all {
        b.put(k, k.as_bytes()).unwrap();
    }
    all.sort();
    for max in [1, 2, 3, 7, 1000] {
        let (k, p, pages) = b.keys("", None, max);
        assert_eq!((&k, p.len()), (&all, 0), "max {max}");
        assert_eq!(pages, all.len().div_ceil(max));
        assert_eq!(b.keys("a/", None, max).0, ["a/1", "a/2/x", "a/2/y"]);
        assert_eq!(b.keys("data/0", None, max).0.len(), 23);
        let (k, p, _) = b.keys("", Some("/"), max);
        assert_eq!((k, p), (["a-b", "a0", "b"].map(String::from).to_vec(), ["a/", "data/", "z/", "é/"].map(String::from).to_vec()));
        let (k, p, _) = b.keys("a/", Some("/"), max);
        assert_eq!((k, p), (vec!["a/1".to_string()], vec!["a/2/".to_string()]));
        // Autre séparateur : même résultat, sans raccourci.
        assert_eq!(b.keys("", Some("-"), max).1, ["a-"]);
    }
    let q = Query { after: "a/2/x".into(), max: 2, ..Default::default() };
    let g = b.store.list("sauve", &q).unwrap();
    assert_eq!(g.objects.iter().map(|o| o.key.as_str()).collect::<Vec<_>>(), ["a/2/y", "a0"]);
}

#[test]
fn attributes_survive_a_restart_and_conditions_hold() {
    let b = bench("attributs");
    let a = Attrs {
        etag: md5_hex(b"1"),
        headers: BTreeMap::from([("content-type".into(), "text/plain".into())]),
        meta: BTreeMap::from([("mtime".into(), "1700000000.25".into())]),
    };
    let o = b.put_if("f", b"1", a.clone(), &[Condition::Absent]).unwrap();
    assert_eq!((o.modified, &o.attrs), (1_700_000_000, &a));
    assert!(matches!(b.put_if("f", b"2", a.clone(), &[Condition::Absent]), Err(StoreError::Precondition)));
    assert!(matches!(b.put_if("f", b"2", a.clone(), &[Condition::Etag("x".into())]), Err(StoreError::Precondition)));
    assert_eq!(b.get("f"), b"1");
    // Journal coupé en pleine ligne : le reste est relu.
    let log = b.dir.join("api-s3/objets.jsonl");
    let mut t = std::fs::read(&log).unwrap();
    t.extend(b"\n{\"p\":\"/S3/sau");
    std::fs::write(&log, t).unwrap();
    let again = Store::open(b.drive.clone(), b.dir.join("api-s3"), Box::new(|_, _| {}), Arc::new(|| 1_000_000)).unwrap();
    assert_eq!(again.head("sauve", "f").unwrap(), o);
    // Attributs seuls remplacés : contenu et ETag gardés.
    let n = again.set_attrs("sauve", "f", Attrs { meta: BTreeMap::from([("mtime".into(), "1600000000".into())]), ..Default::default() }).unwrap();
    assert_eq!((n.modified, n.attrs.etag), (1_600_000_000, md5_hex(b"1")));
    // Sans les attributs gardés, la date reste donnée.
    std::fs::remove_file(&log).unwrap();
    let bare = Store::open(b.drive.clone(), b.dir.join("api-s3"), Box::new(|_, _| {}), Arc::new(|| 1_000_000)).unwrap();
    assert_eq!(bare.head("sauve", "f").unwrap().attrs.meta["mtime"], "1600000000");
}

#[test]
fn an_upload_in_parts_appears_only_once_complete() {
    let b = bench("parties");
    let s = &b.store;
    let (p1, p2) = (vec![1u8; PART_MIN as usize], b"fin".to_vec());
    let id = s.start_upload("sauve", "gros", Attrs::default()).unwrap();
    let send = |n: u32, d: &[u8]| {
        let f = s.staging().unwrap();
        std::fs::write(&f, d).unwrap();
        s.put_part("sauve", "gros", &id, n, &f, &md5_hex(d)).unwrap();
        (n, md5_hex(d))
    };
    send(1, b"brouillon");
    let one = send(1, &p1);
    let two = send(2, &p2);
    assert_eq!(s.parts("sauve", "gros", &id).unwrap().len(), 2, "partie renvoyée : remplacée");
    assert!(s.head("sauve", "gros").is_err());
    let end = |l: &[(u32, String)]| s.finish_upload("sauve", "gros", &id, l, &[]);
    assert!(matches!(end(&[]), Err(StoreError::BadPart)));
    assert!(matches!(end(&[two.clone(), one.clone()]), Err(StoreError::PartOrder)));
    assert!(matches!(end(&[(1, md5_hex(b"autre"))]), Err(StoreError::BadPart)));
    let small = send(3, b"petite");
    let last = send(4, b"z");
    assert!(matches!(end(&[one.clone(), small, last]), Err(StoreError::PartTooSmall)));
    assert!(s.finish_upload("sauve", "autre", &id, std::slice::from_ref(&one), &[]).is_err(), "autre clé");
    let o = end(&[one, two]).unwrap();
    assert_eq!(o.attrs.etag, multipart_etag(&[&p1, &p2]));
    assert_eq!(b.get("gros"), [p1, p2].concat());
    assert!(matches!(s.parts("sauve", "gros", &id), Err(StoreError::NoUpload)));
    assert!(matches!(s.parts("sauve", "gros", "../../espace"), Err(StoreError::NoUpload)));
    // Abandonné : effacé après sept jours.
    s.start_upload("sauve", "oublié", Attrs::default()).unwrap();
    s.expire();
    assert_eq!(s.uploads("sauve").unwrap().len(), 1);
    b.now.fetch_add(UPLOAD_TTL_S + 1, Ordering::SeqCst);
    s.expire();
    assert!(s.uploads("sauve").unwrap().is_empty());
}

// ------------------------------------------------------- requêtes signées

fn mac(k: &[u8], m: &str) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(k).unwrap();
    h.update(m.as_bytes());
    h.finalize().into_bytes().to_vec()
}

/// Date du jour au format de la signature (`AAAAMMJJ`, `AAAAMMJJThhmmssZ`).
fn stamp() -> (String, String) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let (z, s) = ((t / 86_400) as i64 + 719_468, t % 86_400);
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let day = format!("{:04}{m:02}{d:02}", yoe + era * 400 + i64::from(m <= 2));
    let full = format!("{day}T{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60);
    (day, full)
}

#[derive(Clone)]
struct Client {
    /// Adresse jointe, et réglages TLS avec le nom vérifié (HTTPS).
    at: IpAddr,
    tls: Option<(Arc<rustls::ClientConfig>, String)>,
    port: u16,
    id: String,
    secret: String,
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

type Reply = (u16, HashMap<String, String>, Vec<u8>);

impl Client {
    /// Requête signée (AWS Signature Version 4) ; `secret` vide : anonyme.
    async fn send(&self, method: &str, path: &str, query: &str, extra: &[(&str, &str)], body: &[u8]) -> Reply {
        let (day, full) = stamp();
        let host = format!("localhost:{}", self.port);
        let sha = hex::encode(Sha256::digest(body));
        let mut h: BTreeMap<String, String> = extra.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        h.insert("host".into(), host);
        h.insert("x-amz-date".into(), full.clone());
        h.insert("x-amz-content-sha256".into(), sha.clone());
        let names = h.keys().cloned().collect::<Vec<_>>().join(";");
        let lines: String = h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let canonical = format!("{method}\n{path}\n{query}\n{lines}\n{names}\n{sha}");
        let scope = format!("{day}/us-east-1/s3/aws4_request");
        let to_sign = format!("AWS4-HMAC-SHA256\n{full}\n{scope}\n{}", hex::encode(Sha256::digest(canonical)));
        let k = ["us-east-1", "s3", "aws4_request"].iter().fold(mac(format!("AWS4{}", self.secret).as_bytes(), &day), |k, m| mac(&k, m));
        if !self.secret.is_empty() {
            h.insert(
                "authorization".into(),
                format!("AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={names},Signature={}", self.id, hex::encode(mac(&k, &to_sign))),
            );
        }
        let q = if query.is_empty() { String::new() } else { format!("?{query}") };
        let mut r = format!("{method} {path}{q} HTTP/1.1\r\nconnection: close\r\ncontent-length: {}\r\n", body.len());
        h.iter().for_each(|(k, v)| r += &format!("{k}: {v}\r\n"));
        let s = tokio::net::TcpStream::connect((self.at, self.port)).await.unwrap();
        let mut s: Box<dyn Stream> = match &self.tls {
            None => Box::new(s),
            Some((c, name)) => {
                let s = tokio_rustls::TlsConnector::from(c.clone()).connect(name.clone().try_into().unwrap(), s).await.expect("TLS");
                assert_eq!(s.get_ref().1.negotiated_key_exchange_group().unwrap().name(), rustls::NamedGroup::X25519MLKEM768, "échange de clés hybride");
                Box::new(s)
            }
        };
        s.write_all(format!("{r}\r\n").as_bytes()).await.unwrap();
        let _ = s.write_all(body).await;
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        let at = out.windows(4).position(|w| w == b"\r\n\r\n").expect("réponse HTTP");
        let head = String::from_utf8_lossy(&out[..at]).into_owned();
        let code = head.split(' ').nth(1).unwrap().parse().unwrap();
        let hs = head.lines().skip(1).filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.to_lowercase(), v.to_string())).collect();
        (code, hs, out[at + 4..].to_vec())
    }
}

fn text(r: &Reply) -> String {
    String::from_utf8_lossy(&r.2).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_signed_requests_are_served_and_revocation_is_immediate() {
    let b = bench("http");
    let key = |id: &str| AccessKey { defaut: Right::Ecriture, droits: Default::default(), nom: id.into(), id: id.into(), secret: format!("secret-{id}"), le: 0, validite: None };
    let set = Arc::new(RwLock::new(Settings { active: true, port: 0, portee: Scope::Ordinateur, adresse: None, cles: vec![key("CLE1"), key("CLE2")], liens: vec![], revoquees: vec![] }));
    let run = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set.clone(), None).unwrap();
    let c = |id: &str, secret: &str| Client { at: LOCAL, tls: None, port: run.port, id: id.into(), secret: secret.into() };
    let ok = c("CLE1", "secret-CLE1");

    // Anonyme, mauvais secret, clé inconnue : refus, rien d'écrit.
    for bad in [c("CLE1", ""), c("CLE1", "faux"), c("INCONNUE", "secret-CLE1")] {
        for (m, p) in [("PUT", "/sauve/x"), ("GET", "/sauve"), ("GET", "/"), ("DELETE", "/sauve")] {
            assert_eq!(bad.send(m, p, "", &[], b"").await.0, 403, "{m} {p}");
        }
    }
    assert!(b.keys("", None, 10).0.is_empty());

    let r = ok.send("PUT", "/sauve/dossier/a%20b.txt", "", &[("content-type", "text/plain"), ("x-amz-meta-mtime", "1700000000")], b"0123456789").await;
    assert_eq!((r.0, r.1["etag"].as_str()), (200, format!("\"{}\"", md5_hex(b"0123456789")).as_str()), "{}", text(&r));
    let r = ok.send("GET", "/sauve/dossier/a%20b.txt", "", &[], b"").await;
    assert_eq!((r.0, &r.2[..], r.1["content-type"].as_str(), r.1["x-amz-meta-mtime"].as_str()), (200, &b"0123456789"[..], "text/plain", "1700000000"));
    let r = ok.send("GET", "/sauve/dossier/a%20b.txt", "", &[("range", "bytes=2-4")], b"").await;
    assert_eq!((r.0, &r.2[..], r.1["content-range"].as_str()), (206, &b"234"[..], "bytes 2-4/10"));
    assert_eq!(ok.send("GET", "/sauve/dossier/a%20b.txt", "", &[("range", "bytes=50-")], b"").await.0, 416);
    assert_eq!(ok.send("GET", "/sauve/absent", "", &[], b"").await.0, 404);
    assert_eq!(ok.send("HEAD", "/sauve/dossier/a%20b.txt", "", &[], b"").await.1["content-length"], "10");
    let l = text(&ok.send("GET", "/sauve", "encoding-type=url&list-type=2", &[], b"").await);
    assert!(l.contains("<Key>dossier/a%20b.txt</Key>") && l.contains("<KeyCount>1</KeyCount>"), "{l}");

    // Sommes de contrôle : bonnes acceptées, fausses refusées sans rien écrire.
    let r = ok.send("PUT", "/sauve/crc", "", &[("x-amz-checksum-crc32", "y/Q5Jg==")], b"123456789").await;
    assert_eq!(r.0, 200, "{}", text(&r));
    for h in [("x-amz-checksum-crc32", "AAAAAA=="), ("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")] {
        let r = ok.send("PUT", "/sauve/faux", "", &[h], b"123456789").await;
        assert!(r.0 == 400 && text(&r).contains("BadDigest"), "{h:?} {}", text(&r));
    }
    assert!(b.store.head("sauve", "faux").is_err());
    assert_eq!(std::fs::read_dir(b.dir.join("api-s3/recus")).unwrap().count(), 0, "aucun reste");

    // Fichier déposé à la racine : l'erreur dit quoi faire, rien n'est créé.
    for (path, code, hint) in [("/plage.jpg", "InvalidRequest", "create a bucket first"), ("/Plage.jpg", "InvalidBucketName", "lowercase")] {
        let r = ok.send("PUT", path, "", &[], b"\xff\xd8 image").await;
        assert!(r.0 == 400 && text(&r).contains(&format!("<Code>{code}<")) && text(&r).contains(hint), "{}", text(&r));
    }
    assert_eq!(ok.send("PUT", "/nouveau", "", &[], b"").await.0, 200);
    b.drive.lock().unwrap().create("/S3/Mes_Photos", true).unwrap();
    let seen: Vec<_> = b.store.folders().unwrap().into_iter().map(|f| (f.name, f.state)).collect();
    assert_eq!(seen, [("Mes_Photos".into(), FolderState::BadName), ("nouveau".into(), FolderState::Usable), ("sauve".into(), FolderState::Usable)]);

    // Copie, conditions, suppression de plusieurs objets.
    let r = ok.send("PUT", "/sauve/copie", "", &[("x-amz-copy-source", "/sauve/crc")], b"").await;
    assert_eq!(r.0, 200, "{}", text(&r));
    assert_eq!(b.get("copie"), b"123456789");
    assert_eq!(ok.send("PUT", "/sauve/copie", "", &[("if-none-match", "*")], b"z").await.0, 412);
    let tag = format!("\"{}\"", md5_hex(b"123456789"));
    assert_eq!(ok.send("GET", "/sauve/copie", "", &[("if-none-match", &tag)], b"").await.0, 304);
    let xml = b"<Delete><Object><Key>copie</Key></Object><Object><Key>jamais</Key></Object></Delete>";
    let r = ok.send("POST", "/sauve", "delete=", &[], xml).await;
    assert!(r.0 == 200 && text(&r).matches("<Deleted>").count() == 2, "{}", text(&r));
    assert!(b.store.head("sauve", "copie").is_err());
    assert_eq!(ok.send("GET", "/sauve", "versioning=", &[], b"").await.0, 501);

    // Clé révoquée : refusée aussitôt, l'autre continue.
    set.write().unwrap().cles.remove(0);
    assert_eq!(ok.send("GET", "/sauve", "", &[], b"").await.0, 403);
    let two = c("CLE2", "secret-CLE2");
    assert_eq!(two.send("GET", "/sauve", "", &[], b"").await.0, 200);

    // Nœud muet : « réessayez », jamais « objet absent ».
    {
        let mut d = b.drive.lock().unwrap();
        d.sync().unwrap();
        d.clear_cache();
    }
    b.node.down.store(true, Ordering::SeqCst);
    let r = two.send("GET", "/sauve/crc", "", &[], b"").await;
    assert_eq!(r.0, 503, "{}", text(&r));
    b.node.down.store(false, Ordering::SeqCst);
    assert_eq!(two.send("GET", "/sauve/crc", "", &[], b"").await.2, b"123456789");

    // Arrêté : plus personne n'écoute.
    let port = run.port;
    drop(run);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_key_is_refused_until_its_validity_is_renewed() {
    let b = bench("expiree");
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let key = |id: &str, validite| AccessKey { defaut: Right::Ecriture, droits: Default::default(), nom: id.into(), id: id.into(), secret: "s".into(), le: 0, validite };
    let cles = vec![key("PASSE", Some(Validity { jours: 1, depuis: now() - 86_400 })), key("COURT", Some(Validity { jours: 1, depuis: now() - 86_340 })), key("SANS", None)];
    let set = Arc::new(RwLock::new(Settings { active: true, cles, ..Default::default() }));
    let run = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set.clone(), None).unwrap();
    let c = |id: &str| Client { at: LOCAL, tls: None, port: run.port, id: id.into(), secret: "s".into() };
    for id in ["COURT", "SANS"] {
        assert_eq!(c(id).send("PUT", &format!("/sauve/{id}"), "", &[], b"x").await.0, 200, "{id}");
    }
    for (m, p) in [("PUT", "/sauve/x"), ("GET", "/sauve/SANS"), ("GET", "/"), ("DELETE", "/sauve/SANS")] {
        let r = c("PASSE").send(m, p, "", &[], b"").await;
        assert!(r.0 == 403 && text(&r).contains("expired access key"), "{m} {p} {}", text(&r));
    }
    // Échéance atteinte API en marche : refusée sans redémarrage.
    set.write().unwrap().cles[1].validite = Some(Validity { jours: 1, depuis: now() - 86_400 });
    assert_eq!(c("COURT").send("GET", "/sauve/SANS", "", &[], b"").await.0, 403);
    // Durée renouvelée : même identifiant, même secret.
    set.write().unwrap().cles[0].validite = Some(Validity { jours: 30, depuis: now() });
    assert_eq!(c("PASSE").send("GET", "/sauve/SANS", "", &[], b"").await.2, b"x");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_write_queue_asks_to_retry_later() {
    let b = bench("pleine");
    let k = AccessKey { defaut: Right::Ecriture, droits: Default::default(), nom: "k".into(), id: "K".into(), secret: "s".into(), le: 0, validite: None };
    let set = Arc::new(RwLock::new(Settings { active: true, port: 0, portee: Scope::Ordinateur, adresse: None, cles: vec![k], liens: vec![], revoquees: vec![] }));
    let run = serve(0, Facade::new(b.store.clone(), 100, Duration::ZERO), set, None).unwrap();
    let c = Client { at: LOCAL, tls: None, port: run.port, id: "K".into(), secret: "s".into() };
    // Plus gros que le budget, mais rien n'attend : accepté.
    b.drive.lock().unwrap().sync().unwrap();
    assert_eq!(c.send("PUT", "/sauve/gros", "", &[], &[7; 300]).await.0, 200);
    let r = c.send("PUT", "/sauve/autre", "", &[], b"x").await;
    assert!(r.0 == 503 && text(&r).contains("SlowDown"), "{}", text(&r));
    b.drive.lock().unwrap().sync().unwrap();
    assert_eq!(c.send("PUT", "/sauve/autre", "", &[], b"x").await.0, 200);
}

const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn trusting(a: &Authority) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from_pem_slice(a.pem().as_bytes()).unwrap()).unwrap();
    let c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    Arc::new(c.with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth())
}

#[tokio::test(flavor = "multi_thread")]
async fn other_machines_need_https_the_right_certificate_and_a_key() {
    let b = bench("distant");
    let k = AccessKey { defaut: Right::Ecriture, droits: Default::default(), nom: "k".into(), id: "K".into(), secret: "s".into(), le: 0, validite: None };
    let set = Arc::new(RwLock::new(Settings { active: true, port: 0, portee: Scope::Reseau, adresse: None, cles: vec![k], liens: vec![], revoquees: vec![] }));
    let authority = Authority::open(&b.dir).unwrap();
    let pem = authority.pem().to_string();
    // Adresse de cette machine hors boucle locale : vue comme une autre.
    let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    u.connect("192.0.2.1:9").expect("ce test demande une route réseau");
    let lan = u.local_addr().unwrap().ip();
    assert!(!lan.is_loopback());

    // Fermé aux autres machines : personne n'écoute hors de la boucle locale.
    let shut = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set.clone(), None).unwrap();
    assert!(tokio::net::TcpStream::connect((lan, shut.port)).await.is_err());
    drop(shut);

    let run = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set.clone(), Some(Arc::new(Remote { authority, local_only: true, public: None }))).unwrap();
    // Relue du disque : la même autorité, les logiciels gardent leur certificat.
    let again = Authority::open(&b.dir).unwrap();
    assert_eq!(again.pem(), pem);
    let tls = trusting(&again);
    let far = Client { at: lan, tls: Some((tls.clone(), lan.to_string())), port: run.port, id: "K".into(), secret: "s".into() };

    // HTTPS et clé : par l'adresse, ou par un nom.
    assert_eq!(far.send("PUT", "/sauve/loin", "", &[], b"bonjour").await.0, 200);
    let named = Client { tls: Some((tls.clone(), "maison.example".into())), ..far.clone() };
    assert_eq!(named.send("GET", "/sauve/loin", "", &[], b"").await.2, b"bonjour");
    // Sans clé valable : refus.
    for secret in ["", "faux"] {
        assert_eq!(Client { secret: secret.into(), ..far.clone() }.send("GET", "/sauve/loin", "", &[], b"").await.0, 403);
    }
    // Sans HTTPS : refus depuis une autre machine, même avec la clé.
    let plain = Client { tls: None, ..far.clone() };
    let r = plain.send("PUT", "/sauve/clair", "", &[], b"x").await;
    assert!(r.0 == 400 && text(&r).contains("https://"), "{}", text(&r));
    assert!(b.store.head("sauve", "clair").is_err());
    // Cet ordinateur garde les deux.
    assert_eq!(Client { at: LOCAL, ..plain.clone() }.send("GET", "/sauve/loin", "", &[], b"").await.0, 200);
    let near = Client { at: LOCAL, tls: Some((tls, "localhost".into())), ..far.clone() };
    assert_eq!(near.send("GET", "/sauve/loin", "", &[], b"").await.0, 200);
    if let Ok(s) = std::net::TcpStream::connect(("::1", run.port)) {
        drop(s);
        assert_eq!(Client { at: "::1".parse().unwrap(), ..near }.send("GET", "/sauve/loin", "", &[], b"").await.0, 200);
    }

    // Autre autorité : le client refuse de parler à ce serveur.
    let other = b.dir.join("autre");
    std::fs::create_dir_all(&other).unwrap();
    let s = tokio::net::TcpStream::connect((lan, run.port)).await.unwrap();
    let wrong = tokio_rustls::TlsConnector::from(trusting(&Authority::open(&other).unwrap()));
    assert!(wrong.connect(lan.to_string().try_into().unwrap(), s).await.is_err());

    // Ouvert à Internet : le certificat porte aussi l'adresse publique, que
    // cette machine derrière sa box ne connaît pas.
    let public = |s: &str| Client { tls: Some((trusting(&again), s.into())), ..far.clone() };
    let tcp = tokio::net::TcpStream::connect((lan, run.port)).await.unwrap();
    assert!(tokio_rustls::TlsConnector::from(trusting(&again)).connect("198.51.100.7".try_into().unwrap(), tcp).await.is_err());
    let r = Remote { authority: Authority::open(&b.dir).unwrap(), local_only: false, public: Some("198.51.100.7".into()) };
    let wide = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set.clone(), Some(Arc::new(r))).unwrap();
    for name in ["198.51.100.7".to_string(), "maison.example".into(), lan.to_string()] {
        assert_eq!(Client { port: wide.port, ..public(&name) }.send("GET", "/sauve/loin", "", &[], b"").await.0, 200, "{name}");
    }

    // Une machine muette ne bloque personne.
    let _mute = tokio::net::TcpStream::connect((lan, run.port)).await.unwrap();
    assert_eq!(far.send("GET", "/sauve/loin", "", &[], b"").await.0, 200);
}

/// S3m n'accepte pas les formulaires : refus sans attendre leur contenu, qui
/// serait sinon gardé en mémoire avant tout contrôle de clé.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_is_refused_before_its_content() {
    let b = bench("formulaire");
    let set = Arc::new(RwLock::new(Settings { active: true, port: 0, portee: Scope::Ordinateur, adresse: None, cles: vec![], liens: vec![], revoquees: vec![] }));
    let run = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set, None).unwrap();
    for kind in ["multipart/form-data; boundary=b", "Multipart/Form-Data; boundary=b"] {
        let mut s = tokio::net::TcpStream::connect((LOCAL, run.port)).await.unwrap();
        let part = "--b\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nx\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"\r\n\r\ndebut";
        let head = format!("POST /sauve HTTP/1.1\r\nhost: x\r\ncontent-type: {kind}\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{part}\r\n", part.len());
        s.write_all(head.as_bytes()).await.unwrap();
        let mut out = [0; 12];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out)).await.expect("la suite du formulaire est attendue").unwrap();
        assert_eq!(&out, b"HTTP/1.1 501");
    }
}

/// Un logiciel qui envoie tout son fichier avant de lire la réponse doit
/// recevoir le refus, pas une connexion coupée.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_reaches_a_client_still_sending_its_file() {
    let b = bench("refus");
    let set = Arc::new(RwLock::new(Settings { active: true, port: 0, portee: Scope::Reseau, adresse: None, cles: vec![], liens: vec![], revoquees: vec![] }));
    let authority = Authority::open(&b.dir).unwrap();
    let tls = tokio_rustls::TlsConnector::from(trusting(&authority));
    let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    u.connect("192.0.2.1:9").expect("ce test demande une route réseau");
    let lan = u.local_addr().unwrap().ip();
    let run = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set, Some(Arc::new(Remote { authority, local_only: true, public: None }))).unwrap();

    let signed = "PUT /sauve/gros HTTP/1.1\r\nhost: x\r\ncontent-length: 4194304\r\n\r\n";
    // Sans clé, en-tête illisible, HTTP simple venu d'une autre machine.
    for (at, https, head, code) in [(LOCAL, false, signed, "403"), (lan, true, signed, "403"), (LOCAL, false, "PUT\r\n\r\n", "400"), (lan, false, signed, "400")] {
        let s = tokio::net::TcpStream::connect((at, run.port)).await.unwrap();
        let mut s: Box<dyn Stream> = if https { Box::new(tls.connect(lan.to_string().try_into().unwrap(), s).await.unwrap()) } else { Box::new(s) };
        s.write_all(head.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        for _ in 0..4 {
            // Le refus part pendant l'envoi.
            tokio::time::sleep(Duration::from_millis(100)).await;
            s.write_all(&vec![7; 1 << 20]).await.unwrap_or_else(|e| panic!("{at} https={https} {code} : envoi coupé, {e}"));
        }
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap_or_else(|e| panic!("{at} https={https} {code} : réponse perdue, {e}"));
        let out = String::from_utf8_lossy(&out);
        assert!(out.starts_with(&format!("HTTP/1.1 {code} ")), "{at} https={https} : {out}");
    }

    // Un client qui ne ferme jamais ne garde pas la connexion.
    let mut s = tokio::net::TcpStream::connect((LOCAL, run.port)).await.unwrap();
    s.write_all(signed.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    let mut cut = false;
    for _ in 0..20 {
        cut |= s.write_all(b"x").await.is_err();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cut, "connexion gardée ouverte");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bucket_may_point_to_a_folder_and_each_key_has_its_rights() {
    let b = bench("liens");
    {
        let mut d = b.drive.lock().unwrap();
        for p in ["/Docs", "/Docs/Photos Été", "/Docs/Photos Été/2026"] {
            d.create(p, true).unwrap();
        }
        for p in ["/Docs/Photos Été/2026/plage.jpg", "/Docs/secret.txt"] {
            d.create(p, false).unwrap();
            d.write(p, 0, b"contenu").unwrap();
        }
    }
    let cree = b.drive.lock().unwrap().stat("/Docs/Photos Été").unwrap().unwrap().created_at;
    let key = |id: &str, defaut, r: &[(&str, Right)]| AccessKey {
        defaut,
        droits: r.iter().map(|(b, r)| (b.to_string(), *r)).collect(),
        nom: id.into(),
        id: id.into(),
        secret: "s".into(),
        le: 0,
        validite: None,
    };
    let cles = vec![
        key("TOUT", Right::Ecriture, &[]),
        key("LIT", Right::Aucun, &[("photos-ete", Right::Lecture)]),
        key("ECRIT", Right::Lecture, &[("photos-ete", Right::Ecriture)]),
    ];
    let liens = vec![Link { bucket: "photos-ete".into(), dossier: "/Docs/Photos Été".into(), cree }];
    let set = Arc::new(RwLock::new(Settings { active: true, port: 0, portee: Scope::Ordinateur, adresse: None, cles, liens, revoquees: vec![] }));
    let run = serve(0, Facade::new(b.store.clone(), 1 << 30, Duration::ZERO), set.clone(), None).unwrap();
    let c = |id: &str| Client { at: LOCAL, tls: None, port: run.port, id: id.into(), secret: "s".into() };
    let (all, reads, writes) = (c("TOUT"), c("LIT"), c("ECRIT"));
    assert_eq!(all.send("PUT", "/sauve/x", "", &[], b"x").await.0, 200);

    // Chaque clé ne voit que ses buckets ; un bucket relié n'est jamais
    // ouvert par le droit général.
    let seen = |r: Reply| ["photos-ete", "sauve"].map(|n| text(&r).contains(&format!("<Name>{n}<")));
    assert_eq!(seen(all.send("GET", "/", "", &[], b"").await), [false, true]);
    assert_eq!(seen(reads.send("GET", "/", "", &[], b"").await), [true, false]);
    assert_eq!(seen(writes.send("GET", "/", "", &[], b"").await), [true, true]);
    assert_eq!(all.send("GET", "/photos-ete/2026/plage.jpg", "", &[], b"").await.0, 403);

    // Lecture seule : tout ce qui écrit est refusé.
    assert_eq!(reads.send("GET", "/photos-ete/2026/plage.jpg", "", &[], b"").await.2, b"contenu");
    assert_eq!(reads.send("GET", "/photos-ete", "list-type=2", &[], b"").await.0, 200);
    let del = b"<Delete><Object><Key>2026/plage.jpg</Key></Object></Delete>";
    for (m, p, q, body) in [
        ("PUT", "/photos-ete/n", "", &b"n"[..]),
        ("DELETE", "/photos-ete/2026/plage.jpg", "", b""),
        ("POST", "/photos-ete", "delete=", del),
        ("POST", "/photos-ete/n", "uploads=", b""),
        ("DELETE", "/photos-ete", "", b""),
        ("PUT", "/autre", "", b""),
        ("GET", "/sauve/x", "", b""),
    ] {
        assert_eq!(reads.send(m, p, q, &[], body).await.0, 403, "{m} {p}?{q}");
    }
    // Copier demande de pouvoir lire la source.
    assert_eq!(all.send("PUT", "/sauve/vol", "", &[("x-amz-copy-source", "/photos-ete/2026/plage.jpg")], b"").await.0, 403);
    assert_eq!(writes.send("PUT", "/photos-ete/copie", "", &[("x-amz-copy-source", "/sauve/x")], b"").await.0, 200);
    assert_eq!(writes.send("PUT", "/sauve/y", "", &[], b"y").await.0, 403);

    // Écrit au bon endroit ; ni le dossier ni ses voisins ne sont atteints.
    assert_eq!(writes.send("PUT", "/photos-ete/a/b.txt", "", &[], b"ab").await.0, 200);
    assert!(b.drive.lock().unwrap().stat("/Docs/Photos Été/a/b.txt").unwrap().is_some());
    assert!(writes.send("GET", "/photos-ete/../secret.txt", "", &[], b"").await.0 >= 400);
    for k in ["a/b.txt", "copie", "2026/plage.jpg"] {
        assert_eq!(writes.send("DELETE", &format!("/photos-ete/{k}"), "", &[], b"").await.0, 204);
    }
    assert_eq!(writes.send("DELETE", "/photos-ete", "", &[], b"").await.0, 403);
    assert!(b.drive.lock().unwrap().stat("/Docs/Photos Été").unwrap().is_some_and(|m| m.is_dir));

    // Droit changé : effet immédiat.
    set.write().unwrap().cles[1].droits.insert("photos-ete".into(), Right::Ecriture);
    assert_eq!(reads.send("PUT", "/photos-ete/n", "", &[], b"n").await.0, 200);

    // Dossier renommé hors de S3m, puis un autre à sa place : jamais servi.
    b.drive.lock().unwrap().rename("/Docs/Photos Été", "/Docs/Rangé", false).unwrap();
    assert_eq!(writes.send("GET", "/photos-ete/n", "", &[], b"").await.0, 404);
    b.store.set_links(vec![Link { bucket: "photos-ete".into(), dossier: "/Docs/Rangé".into(), cree: cree + 1 }]);
    assert_eq!(writes.send("GET", "/photos-ete/n", "", &[], b"").await.0, 404);
    b.store.set_links(vec![Link { bucket: "photos-ete".into(), dossier: "/Docs/Rangé".into(), cree }]);
    assert_eq!(writes.send("GET", "/photos-ete/n", "", &[], b"").await.2, b"n");
}

#[test]
fn the_local_network_excludes_the_internet() {
    let near = |h: &str, p: &str| nearby(h.parse().unwrap(), p.parse().unwrap());
    for (h, p) in [
        ("192.168.1.20", "192.168.1.7"),
        ("192.168.1.20", "10.8.0.2"),
        ("::ffff:192.168.1.20", "::ffff:172.17.0.1"),
        ("203.0.113.5", "203.0.113.5"),
        ("100.70.0.1", "100.99.0.2"),
        ("2001:db8:1:2::20", "2001:db8:1:2:abcd::7"),
        ("2001:db8:1:2::20", "fe80::1"),
        ("fd00::1", "fd12::9"),
    ] {
        assert!(near(h, p), "{p} vers {h}");
    }
    for (h, p) in [
        ("192.168.1.20", "203.0.113.9"),
        ("::ffff:192.168.1.20", "::ffff:203.0.113.9"),
        ("203.0.113.5", "203.0.113.6"),
        ("192.168.1.20", "100.99.0.2"),
        ("192.168.1.20", "172.32.0.1"),
        ("2001:db8:1:2::20", "2001:db8:1:3::7"),
    ] {
        assert!(!near(h, p), "{p} vers {h}");
    }
}

#[test]
fn a_public_address_is_an_address_or_a_name_reachable_from_the_internet() {
    for (s, want) in [(" https://Maison.Exemple.fr/ ", "maison.exemple.fr"), ("198.51.100.7", "198.51.100.7"), ("[2a01:db8::7]", "2a01:db8::7")] {
        assert_eq!(public_address(s).unwrap(), want);
    }
    for s in ["", "maison", "192.168.1.20", "100.70.0.1", "fe80::1", "a.fr:8780", "a.fr/x", "1.2.3", "-a.fr", "a..fr", "a b.fr", "http://a.fr"] {
        assert!(public_address(s).is_err(), "{s}");
    }
}

#[test]
fn a_key_from_before_the_rights_keeps_its_access() {
    let s: Settings = serde_json::from_str(r#"{"active":true,"port":8780,"cles":[{"nom":"n","id":"K","secret":"s","le":1}]}"#).unwrap();
    assert_eq!(s.right(&s.cles[0], "sauve"), Right::Ecriture);
    assert_eq!(s.portee, Scope::Ordinateur);
    // L'ancien interrupteur ouvert valait réseau local, jamais Internet.
    let old = |on: &str| serde_json::from_str::<Settings>(&format!(r#"{{"active":true,"distant":{on}}}"#)).unwrap().portee;
    assert_eq!((old("true"), old("false")), (Scope::Reseau, Scope::Ordinateur));
    let kept: Settings = serde_json::from_str(&serde_json::to_string(&Settings { portee: Scope::Internet, ..s }).unwrap()).unwrap();
    assert_eq!(kept.portee, Scope::Internet);
}
