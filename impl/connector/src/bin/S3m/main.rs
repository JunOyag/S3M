//! `S3m` — application de bureau du Connecteur (`deploiement.packaging`) :
//! barre des tâches sous Windows, zone de notification et page « Mes
//! identités » sous Linux.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(windows)]
#[path = "windows.rs"]
mod app;

#[cfg(windows)]
fn main() {
    app::main()
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    use s3m_protocol::i18n::{self, tr};
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    println!("S3m {}", s3m_connector::BUILD);
    if args.iter().any(|a| a == "--version" || a == "-V") {
        return;
    }
    let fail = |e: &str, code: i32| -> ! {
        eprintln!("{}", tr(&format!("erreur : {e}")));
        std::process::exit(code)
    };
    let lang = i18n::take_lang_arg(&mut args).unwrap_or_else(|e| fail(&e.to_string(), 2));
    if let Err(e) = s3m_connector::daemon::take_network(&mut args) {
        fail(&e.to_string(), 2);
    }
    let session = args.iter().any(|a| a == "--session");
    args.retain(|a| a != "--session");
    if !args.is_empty() {
        fail("usage : S3m [--net mainnet|testnet] [--lang fr|en|ko]", 2);
    }
    let opt = s3m_connector::desktop::Options { lang, session };
    if let Err(e) = s3m_connector::desktop::run(s3m_connector::setup::app_dir(), opt).await {
        fail(&e, 1);
    }
    // Un envoi interrompu ne retient pas le programme : le journal local le
    // reprendra.
    std::process::exit(0);
}

#[cfg(not(any(windows, target_os = "linux")))]
fn main() {
    eprintln!("S3m : application de bureau pour Windows et Linux ; utilisez s3m-connector.");
    std::process::exit(1);
}
