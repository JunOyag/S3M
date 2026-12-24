//! `deploiement.monitoring` : historique de 24 h, tranches, seuils d'alerte.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use s3m_node::monitoring::*;
use serde_json::{json, Value};

const NOW: u64 = 1_800_000_000;
const G: u64 = 1 << 30;

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-monitoring-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn sample(at: u64) -> Sample {
    Sample {
        at,
        ms: 5_000,
        cpu: 20.0,
        cpu_s3m: 5.0,
        temp: Some(50.0),
        mem_used: 4 * G,
        mem_total: 16 * G,
        mem_s3m: G / 4,
        received: 5_000,
        sent: 10_000,
        disks: vec![DiskSample { id: "D".into(), used: 50 * G, total: 100 * G, read: 5_000_000, written: 0 }],
    }
}

fn monitor(dir: &std::path::Path, from: u64, to: u64, f: impl Fn(&mut Sample)) -> Monitor {
    let mut m = Monitor::open(dir, from);
    m.disks.insert("D".into(), DiskInfo { paths: vec!["/data".into()], volumes: vec![1] });
    add(&mut m, from, to, f);
    m
}

fn add(m: &mut Monitor, from: u64, to: u64, f: impl Fn(&mut Sample)) {
    for at in (from..=to).step_by(5) {
        let mut s = sample(at);
        f(&mut s);
        m.push(s);
    }
}

fn keys(m: &Monitor) -> Vec<String> {
    m.exceeded.iter().map(Exceeded::key).collect()
}

#[test]
fn history_covers_24_hours_and_survives_a_restart() {
    let dir = temp_dir("histoire");
    let mut m = monitor(&dir, NOW - 26 * 3_600, NOW, |_| {});
    assert_eq!(m.len() as u64, KEEP_S / PERIOD_S);
    m.flush(NOW);
    let files = || std::fs::read_dir(dir.join("monitoring")).unwrap().map(|e| e.unwrap()).collect::<Vec<_>>();
    assert!((24..=26).contains(&files().len()), "un fichier par heure : {}", files().len());
    let size: u64 = files().iter().map(|f| f.metadata().unwrap().len()).sum();
    assert!(size < MAX_BYTES / 2, "{size}");
    // Seuls les nouveaux relevés sont ajoutés.
    add(&mut m, NOW + 5, NOW + 50, |_| {});
    m.flush(NOW + 50);
    let grown: u64 = files().iter().map(|f| f.metadata().unwrap().len()).sum();
    assert!(grown.abs_diff(size) < size / 20);
    let again = Monitor::open(&dir, NOW + 60);
    assert!(!again.incomplete && again.len() + 3 > m.len(), "{} / {}", again.len(), m.len());
    // Ligne coupée par un arrêt brutal : signalée, le reste est gardé.
    let last = files().into_iter().map(|e| e.path()).max().unwrap();
    let mut raw = std::fs::read(&last).unwrap();
    raw.truncate(raw.len() - 20);
    std::fs::write(&last, raw).unwrap();
    let mut cut = Monitor::open(&dir, NOW + 60);
    assert!(cut.incomplete);
    assert_eq!(cut.len(), again.len() - 1);
    add(&mut cut, NOW + 60, NOW + 60, |_| {});
    cut.flush(NOW + 60);
    assert_eq!(Monitor::open(&dir, NOW + 60).len(), cut.len(), "la suite repart à la ligne");
    // Place bornée : les heures les plus anciennes partent d'abord.
    cut.flush_within(NOW + 60, size / 2);
    let kept = Monitor::open(&dir, NOW + 65);
    assert!(kept.len() > 1_000 && kept.len() < cut.len() * 6 / 10, "{}", kept.len());
}

#[test]
fn an_unwritable_history_does_not_stop_the_readings() {
    let dir = temp_dir("plein");
    std::fs::write(dir.join("monitoring"), b"un fichier a la place du dossier").unwrap();
    let mut m = monitor(&dir, NOW, NOW + 60, |_| {});
    m.flush(NOW + 60);
    assert!(m.incomplete);
    std::fs::remove_file(dir.join("monitoring")).unwrap();
    m.flush(NOW + 65);
    assert_eq!(Monitor::open(&dir, NOW + 70).len(), m.len(), "rien n'est perdu");
}

#[test]
fn a_corrected_clock_moves_the_readings_without_gap_or_peak() {
    let dir = temp_dir("horloge");
    let before = NOW - 7_200;
    monitor(&dir, before, before + 100, |_| {}).flush(before + 100);
    // Démarrage avec une heure fausse (en retard d'un jour) : l'historique
    // daté après cet instant ne peut pas être gardé dans l'ordre.
    let mut m = Monitor::open(&dir, before + 200);
    add(&mut m, before + 200, before + 400, |_| {});
    m.shift(3_600);
    add(&mut m, before + 405 + 3_600, before + 500 + 3_600, |_| {});
    let v = m.view(&json!({ "from": before + 3_800, "to": before + 4_100, "step": 5 }), NOW).unwrap();
    assert!(v["series"]["cpu"].as_array().unwrap().iter().all(|x| x == 20.0), "ni trou ni pic");
    m.flush(before + 4_100);
    let again = Monitor::open(&dir, before + 4_200);
    assert_eq!((again.len(), again.incomplete), (m.len(), false));
    let old = again.view(&json!({ "from": before, "to": before + 100, "step": 5 }), NOW).unwrap();
    assert_eq!(old["series"]["cpu"][3], 20.0, "le démarrage précédent n'est pas décalé");
}

#[test]
fn slices_give_mean_maximum_last_value_and_volume() {
    let dir = temp_dir("tranches");
    let start = NOW - NOW % 3_600 - 3_600;
    let m = monitor(&dir, start, NOW, |s| {
        if s.at == start + 30 {
            s.cpu = 80.0;
            s.disks[0].read = 50_000_000;
            s.temp = None;
        }
        s.mem_used = 4 * G + s.at - start;
    });
    let v = m.view(&json!({ "from": start, "to": start + 120, "step": 60 }), NOW).unwrap();
    let s = &v["series"];
    assert_eq!((&s["cpu"][0], &s["cpu_max"][0], &s["cpu"][1]), (&json!(25.0), &json!(80.0), &json!(20.0)));
    assert_eq!(s["mem"][0], 4 * G + 55, "dernière valeur");
    assert_eq!(s["rx"][0], 1_000);
    let d = &v["disks"][0]["series"];
    assert_eq!((&d["read_bytes"][0], &d["read_max"][0]), (&json!(105_000_000), &json!(10_000_000)));
    assert_eq!((&d["read"][0], &d["pct"][0]), (&json!(1_750_000), &json!(50.0)));
    // Sans relevé : `null`, jamais zéro.
    let v = m.view(&json!({ "from": start - 600, "to": start + 59, "step": 60 }), NOW).unwrap();
    assert_eq!((&v["series"]["cpu"][0], &v["disks"][0]["series"]["read"][0]), (&Value::Null, &Value::Null));
    assert_eq!(v["series"]["cpu"][10], 25.0);
}

#[test]
fn the_slice_follows_the_window_and_the_answer_is_bounded() {
    let dir = temp_dir("fenetre");
    let m = monitor(&dir, NOW - KEEP_S + 5, NOW, |_| {});
    let step = |span: u64| m.view(&json!({ "from": NOW - span }), NOW).unwrap()["step"].as_u64().unwrap();
    assert_eq!([KEEP_S, 21_600, 7_200, 1_800, 300].map(step), [300, 60, 60, 5, 5]);
    assert!(m.view(&json!({ "step": 5 }), NOW).is_err(), "5 s : 2 h au plus");
    assert!(m.view(&json!({ "step": 7 }), NOW).is_err());
    let v = m.view(&json!({ "from": NOW - 7_200, "step": 5 }), NOW).unwrap();
    assert!(v["slots"].as_u64().unwrap() <= MAX_SLOTS + 1);
    assert!(v.to_string().len() < 400_000, "{}", v.to_string().len());
    // Demandes absurdes : bornées, sans panique.
    for q in [json!({ "from": 0, "to": 0 }), json!({ "from": u64::MAX, "to": 5 }), json!({ "from": "x" }), json!(null)] {
        assert!(m.view(&q, NOW).is_ok());
    }
}

#[test]
fn an_average_over_the_limit_alerts_once_until_it_falls_5_points_below() {
    let dir = temp_dir("seuil");
    let mut m = Monitor::open(&dir, NOW);
    m.thresholds.cpu = Limit { on: true, pct: 80, minutes: 2 };
    let mut at = NOW;
    let mut run = |m: &mut Monitor, cpu: f32, s: u64| {
        add(m, at, at + s - 5, |x| x.cpu = cpu);
        at += s;
        keys(m)
    };
    assert!(run(&mut m, 100.0, 100).is_empty(), "moins de 90 % des relevés");
    assert_eq!(run(&mut m, 100.0, 20), ["seuil:processeur"]);
    assert_eq!(run(&mut m, 78.0, 600), ["seuil:processeur"], "78 % : pas encore 5 points dessous");
    assert!(run(&mut m, 70.0, 300).is_empty());
    assert!(run(&mut m, 78.0, 600).is_empty(), "sous le seuil : pas de nouvelle alerte");
    assert!(run(&mut m, 100.0, 5).is_empty(), "un pic n'est pas une moyenne");
    assert_eq!(run(&mut m, 100.0, 120), ["seuil:processeur"]);
    // Veille : la mesure manque, l'alerte en cours reste.
    at += 3_600;
    let mut run = |m: &mut Monitor, cpu: f32, s: u64| {
        add(m, at, at + s - 5, |x| x.cpu = cpu);
        at += s;
        keys(m)
    };
    assert_eq!(run(&mut m, 10.0, 30), ["seuil:processeur"]);
    assert!(run(&mut m, 10.0, 90).is_empty());
    assert_eq!(run(&mut m, 95.0, 300), ["seuil:processeur"]);
    m.thresholds.cpu.on = false;
    m.watch();
    assert!(m.exceeded.is_empty(), "seuil désactivé");
}

#[test]
fn each_disk_has_its_own_limit_and_alert() {
    let dir = temp_dir("disques");
    let fill = |a: u64, b: u64| {
        move |s: &mut Sample| {
            s.disks[0].used = a * G;
            s.disks.push(DiskSample { id: "E".into(), used: b * G, ..s.disks[0].clone() });
        }
    };
    let mut m = monitor(&dir, NOW, NOW, fill(95, 95));
    m.disks.insert("E".into(), DiskInfo::default());
    assert_eq!(keys(&m), ["seuil:disque:D", "seuil:disque:E"], "actif par défaut");
    // Disque rempli à l'avance par S3m : son seuil est relevé.
    m.disk_thresholds.insert("E".into(), DiskLimit { on: true, pct: 98 });
    add(&mut m, NOW + 5, NOW + 5, fill(95, 95));
    assert_eq!(keys(&m), ["seuil:disque:D", "seuil:disque:E"], "95 % : moins de 5 points sous 98 %");
    add(&mut m, NOW + 10, NOW + 10, fill(84, 92));
    assert!(keys(&m).is_empty());
    add(&mut m, NOW + 15, NOW + 15, fill(84, 97));
    assert!(keys(&m).is_empty());
    let (title, text) = Exceeded::Disk { id: "D".into(), value: 91.4, limit: 90 }.text(|_| 3 * G);
    assert_eq!(title, "Disque presque plein");
    assert_eq!(
        s3m_protocol::i18n::english(&title) + "\n" + &text.lines().map(s3m_protocol::i18n::english).collect::<Vec<_>>().join("\n"),
        "Disk almost full\nDisk D is 91% full (limit: 90%).\nS3m's share of this disk: 3.0 GiB."
    );
    assert_eq!(text, "Disque D occupé à 91 % (seuil : 90 %).\nPart de S3m sur ce disque : 3.0 Gio.");
}

#[test]
fn a_missing_temperature_is_not_zero() {
    let dir = temp_dir("temperature");
    let m = monitor(&dir, NOW, NOW + 60, |s| s.temp = None);
    let v = m.view(&json!({ "from": NOW }), NOW + 60).unwrap();
    assert_eq!(v["temperature"], false);
    assert!(v["series"]["temp"].as_array().unwrap().iter().all(Value::is_null));
    assert!(is_cpu_sensor("coretemp Package id 0") && is_cpu_sensor("k10temp Tctl") && is_cpu_sensor("PMU tdie3"));
    assert!(!is_cpu_sensor("nvme Composite") && !is_cpu_sensor("GPU"));
}

#[test]
fn the_date_of_a_full_disk_needs_6_hours_and_a_growth() {
    let dir = temp_dir("plein-le");
    let forecast = |hours: u64, per_hour: u64| {
        let from = NOW - hours * 3_600;
        let m = monitor(&dir, from, NOW, |s| s.disks[0].used = 40 * G + (s.at - from) * per_hour / 3_600);
        let v = m.view(&json!({}), NOW).unwrap();
        (v["disks"][0]["forecast"].as_str().unwrap().to_string(), v["disks"][0]["full_at"].as_u64())
    };
    assert_eq!(forecast(5, G), ("short".into(), None));
    assert_eq!(forecast(8, 0), ("flat".into(), None));
    assert_eq!(forecast(8, 1 << 20), ("flat".into(), None), "plus d'un an");
    let (kind, at) = forecast(10, G);
    assert_eq!(kind, "eta");
    // 40 + 10 Gio occupés sur 100, 1 Gio par heure : plein dans 50 h.
    assert!(at.unwrap().abs_diff(NOW + 50 * 3_600) < 600, "{at:?}");
}

#[test]
fn limits_are_bounded() {
    let d = DiskThresholds::default();
    let t = Thresholds::default();
    assert!(check(&t, &d).is_ok());
    assert_eq!((t.cpu.on, t.memory.on, t.disk.on), (false, false, true));
    for bad in [
        Thresholds { disk: DiskLimit { on: true, pct: 9 }, ..t },
        Thresholds { cpu: Limit { on: true, pct: 100, minutes: 5 }, ..t },
        Thresholds { memory: Limit { on: true, pct: 50, minutes: 0 }, ..t },
        Thresholds { memory: Limit { on: true, pct: 50, minutes: 1_441 }, ..t },
    ] {
        assert!(check(&bad, &d).is_err());
        assert_eq!(valid(bad, &d).0, t, "fichier modifié à la main : valeurs par défaut");
    }
    assert!(check(&t, &[("D".to_string(), DiskLimit { on: false, pct: 5 })].into()).is_err());
}

#[test]
fn a_path_belongs_to_its_deepest_mount() {
    let m = ["/", "/mnt/a", "/mnt/ab", "c:\\"].map(String::from);
    assert_eq!(mount_of("/mnt/ab/x", &m), Some(2));
    assert_eq!(mount_of("/mnt/a", &m), Some(1));
    assert_eq!(mount_of("/srv", &m), Some(0));
    assert_eq!(mount_of("c:\\s3m", &m), Some(3));
    assert_eq!(mount_of("d:\\s3m", &m), None);
}

/// Machine réelle : processeur, mémoire et disque du dossier temporaire.
#[test]
fn this_machine_is_measured() {
    let dir = temp_dir("reel");
    let m = Arc::new(Mutex::new(Monitor::open(&dir, NOW)));
    let d = dir.clone();
    start(&m, Arc::new(move || vec![(d.clone(), Some(1)), (d.join("absent"), Some(2))]));
    for _ in 0..200 {
        if !m.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let m = m.lock().unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let v = m.view(&json!({ "from": now - 60, "step": 60 }), now + 1).unwrap();
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
    let last = |x: &Value| x.as_array().unwrap().iter().rev().find_map(Value::as_f64);
    assert!(last(&v["series"]["mem_pct"]).unwrap() > 1.0);
    assert!(last(&v["series"]["mem_s3m"]).unwrap() > 1e6);
    assert!(last(&v["series"]["cpu"]).is_some());
    let d = &v["disks"].as_array().unwrap()[0];
    assert_eq!(d["volumes"], json!([1, 2]), "un disque, deux volumes : une ligne");
    assert!(d["total"].as_u64().unwrap() > G && last(&d["series"]["used"]).unwrap() > 0.0);
}
