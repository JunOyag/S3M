//! Icône de la zone de notification (`StatusNotifierItem`, par D-Bus).

use ksni::menu::{CheckmarkItem, RadioGroup, RadioItem, StandardItem, Submenu};
use ksni::{MenuItem, ToolTip, TrayMethods};
use s3m_protocol::i18n::{tr, Lang};

use super::{archived_name, session::log, Act, Cmd, Msg, Phase, Tx, View};
use crate::daemon::TrayState;

pub struct Icon {
    pub view: View,
    pub tx: Tx,
}

/// Affiche l'icône ; `None` sans bus de session. Un bureau sans zone de
/// notification est signalé par [`Msg::Icon`], et suivi : l'icône paraît si
/// elle devient possible.
pub async fn spawn(view: View, tx: Tx) -> Option<ksni::Handle<Icon>> {
    match (Icon { view, tx }).assume_sni_available(true).spawn().await {
        Ok(h) => Some(h),
        Err(e) => {
            log(&format!("icon: {e}"));
            None
        }
    }
}

/// Le `_` annonce un raccourci dans un libellé de menu.
fn plain(s: &str) -> String {
    s.replace('_', "__")
}

/// Pixels RVBA d'un fichier d'icône, dans l'ordre du protocole (ARVB).
fn pixels(state: TrayState) -> Vec<u8> {
    let raw: &[u8] = match state {
        TrayState::Ok => include_bytes!("../../assets/tray-ok.rgba"),
        TrayState::Syncing => include_bytes!("../../assets/tray-sync.rgba"),
        TrayState::Paused | TrayState::Starting => include_bytes!("../../assets/tray-paused.rgba"),
        TrayState::Offline => include_bytes!("../../assets/tray-offline.rgba"),
        TrayState::Error => include_bytes!("../../assets/tray-error.rgba"),
    };
    raw.as_chunks::<4>().0.iter().flat_map(|p| [p[3], p[0], p[1], p[2]]).collect()
}

impl Icon {
    fn send(&self, c: Cmd) {
        let _ = self.tx.send(Msg::Cmd(c, None));
    }
}

fn info(text: &str) -> MenuItem<Icon> {
    StandardItem { label: plain(text), enabled: false, ..Default::default() }.into()
}

fn command(src: &str, c: Cmd) -> MenuItem<Icon> {
    StandardItem {
        label: tr(src),
        activate: Box::new(move |t: &mut Icon, _| t.send(c.clone())),
        ..Default::default()
    }
    .into()
}

impl ksni::Tray for Icon {
    fn id(&self) -> String {
        match s3m_protocol::network::current() {
            s3m_protocol::network::Network::Mainnet => "s3m".into(),
            n => format!("s3m-{n}"),
        }
    }

    fn title(&self) -> String {
        "S3m".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![ksni::Icon { width: 32, height: 32, data: pixels(self.view.overall) }]
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip { title: "S3m".into(), description: super::session::escape(&self.view.text), ..Default::default() }
    }

    /// Clic gauche : page « Mes identités ».
    fn activate(&mut self, _x: i32, _y: i32, _token: Option<String>) {
        self.send(Cmd::Page);
    }

    fn tray_available(&self) {
        let _ = self.tx.send(Msg::Icon(true));
    }

    fn tray_unavailable(&self, reason: ksni::Error) -> bool {
        log(&format!("icon: {reason}"));
        let _ = self.tx.send(Msg::Icon(false));
        true
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let v = &self.view;
        if v.quitting {
            return vec![info(&tr("Arrêt de S3m…"))];
        }
        let many = v.idents.len() > 1;
        let head = if many { format!("{} — {}", tr(&format!("{} identités", v.idents.len())), v.text) } else { v.text.clone() };
        let mut m = vec![info(&head), MenuItem::Separator];
        for id in &v.idents {
            let mut sub = vec![info(&tr(&id.text)), MenuItem::Separator];
            for a in Act::offered(id.phase, many) {
                if matches!(a, Act::Sync | Act::Unmount) && id.phase == Phase::Running {
                    sub.push(MenuItem::Separator);
                }
                sub.push(command(a.label(id), Cmd::Ident(id.key, a)));
            }
            m.push(Submenu { label: plain(&id.name), submenu: sub, ..Default::default() }.into());
        }
        m.push(MenuItem::Separator);
        m.push(command("Mes identités…", Cmd::Page));
        m.push(command("Ajouter une identité…", Cmd::Add));
        let archived = v
            .archived
            .iter()
            .map(|a| {
                let date = tr(&format!("archivée le {}", crate::identities::date_fr(a.retired_at)));
                Submenu {
                    label: plain(&format!("{} — {date}", archived_name(a))),
                    submenu: vec![
                        command("Réactiver", Cmd::Restore(a.dir.clone())),
                        // Confirmée dans la page.
                        command("Supprimer définitivement…", Cmd::Page),
                    ],
                    ..Default::default()
                }
                .into()
            })
            .collect::<Vec<_>>();
        m.push(Submenu { label: tr("Identités archivées"), enabled: !archived.is_empty(), submenu: archived, ..Default::default() }.into());
        let on = v.autostart;
        m.push(
            CheckmarkItem {
                label: tr("Démarrer avec la session"),
                checked: on,
                activate: Box::new(move |t: &mut Icon, _| t.send(Cmd::Autostart(!on))),
                ..Default::default()
            }
            .into(),
        );
        m.push(
            Submenu {
                label: tr("Langue"),
                submenu: vec![RadioGroup {
                    selected: Lang::ALL.iter().position(|l| *l == v.lang).unwrap_or(0),
                    select: Box::new(|t: &mut Icon, i, _| t.send(Cmd::Lang(Lang::ALL[i]))),
                    options: Lang::ALL.iter().map(|l| RadioItem { label: l.name().into(), ..Default::default() }).collect(),
                }
                .into()],
                ..Default::default()
            }
            .into(),
        );
        m.push(command("Ouvrir les journaux", Cmd::Logs));
        m.push(MenuItem::Separator);
        m.push(command("Quitter S3m", Cmd::Quit));
        m
    }
}
