//! Réseaux mainnet et testnet (`network.reseaux`), partie connector :
//! option `--net`, liste d'amorçage de confiance, stockage par réseau.

use s3m_connector::daemon::{check_network, take_network, Config};
use s3m_protocol::network::{self, Network};

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// Invariant 7 : sans `--net`, mainnet ; `--net` retiré des arguments.
/// (Un seul test touche au réseau du processus.)
#[test]
fn the_net_option_selects_the_network_and_defaults_to_mainnet() {
    let mut a = args(&["c.json"]);
    assert_eq!(take_network(&mut a).unwrap(), Network::Mainnet);
    assert_eq!(a, args(&["c.json"]));
    let mut a = args(&["--net", "testnet", "c.json"]);
    assert_eq!(take_network(&mut a).unwrap(), Network::Testnet);
    assert_eq!(network::current(), Network::Testnet);
    assert_eq!(a, args(&["c.json"]));
    let mut a = args(&["c.json", "--net=mainnet"]);
    assert_eq!(take_network(&mut a).unwrap(), Network::Mainnet);
    assert!(take_network(&mut args(&["--net", "devnet"])).is_err());
    assert!(take_network(&mut args(&["--net"])).is_err());
    network::set_current(Network::Mainnet);
}

fn config() -> Config {
    serde_json::from_value(serde_json::json!({
        "seed_file": "user.seed", "data_dir": "data",
        "node": { "addr": "/ip4/192.168.1.9/tcp/4001", "node_id": "00", "salt": "00" },
        "dht_bootstrap": ["/ip4/203.0.113.4/tcp/4001/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d"]
    }))
    .unwrap()
}

/// Liste de confiance du réseau en tête, adresses configurées ensuite.
#[test]
fn the_trusted_list_of_the_network_is_added_to_the_configuration() {
    let c = config().with_trusted_bootstrap(Network::Testnet);
    let trusted = network::bootstrap(Network::Testnet);
    assert_eq!(c.dht_bootstrap[..trusted.len()], *trusted);
    assert_eq!(c.dht_bootstrap.len(), trusted.len() + 1);
    let m = config().with_trusted_bootstrap(Network::Mainnet);
    let trusted = network::bootstrap(Network::Mainnet);
    assert_eq!(m.dht_bootstrap[..trusted.len()], *trusted);
}

/// Dossier de données par réseau (l'adresse directe retenue `node.addr` y
/// vit, une par réseau) ; données d'un autre réseau : refus.
#[test]
fn data_live_in_a_folder_per_network_and_the_other_network_is_refused() {
    let c = config().for_network(Network::Testnet);
    assert_eq!(c.data_dir, std::path::Path::new("data").join("testnet"));
    let dir = std::env::temp_dir().join(format!("s3m-conn-net-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    check_network(&dir, Network::Mainnet).unwrap();
    check_network(&dir, Network::Mainnet).unwrap();
    let e = check_network(&dir, Network::Testnet).unwrap_err().to_string();
    assert!(e.contains("--net mainnet"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}
