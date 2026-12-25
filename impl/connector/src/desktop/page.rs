//! Page « Mes identités » : mêmes commandes que le menu de l'icône, sous les
//! protections de l'API locale (`deploiement.packaging#api-locale`).

use std::path::Path;
use std::sync::{Arc, Mutex};

use s3m_protocol::i18n::Lang;
use serde_json::{json, Value};
use tokio::sync::oneshot;

use super::{archived_dir, archived_name, dir_name, Act, Cmd, Msg, Phase, Tx, View};
use crate::local_http::{serve_with_map, ActionFn, ServerStop, StatusFn};

/// Sert la page ; port et jeton gardés dans le dossier de l'application.
pub async fn serve(app: &Path, view: Arc<Mutex<View>>, tx: Tx) -> std::io::Result<(String, ServerStop)> {
    let status: StatusFn = {
        let view = view.clone();
        Arc::new(move || status(&view.lock().unwrap()))
    };
    let action: ActionFn = Arc::new(move |name, v| {
        let c = command(&view.lock().unwrap(), name, &v)?;
        let mut out = json!({ "ok": true });
        for c in c {
            let lang = matches!(c, Cmd::Lang(_));
            let (reply, answer) = oneshot::channel();
            tx.send(Msg::Cmd(c.clone(), Some(reply))).map_err(|_| "S3m s'arrête")?;
            out = answer.blocking_recv().map_err(|_| "S3m s'arrête")??;
            if let (true, Cmd::Lang(l)) = (lang, c) {
                // La page suit la langue de S3m.
                out["langue"] = json!(code(l));
                return Ok(out);
            }
        }
        Ok(out)
    });
    serve_with_map(0, status, action, None, crate::setup::ASSETS, Some(app)).await
}

/// Code d'une langue, en majuscules : « ko » serait traduit comme l'unité.
fn code(l: Lang) -> String {
    l.code().to_uppercase()
}

/// Nom d'action de la page pour une action d'identité.
fn action_name(a: Act) -> &'static str {
    match a {
        Act::Files => "files",
        Act::Dash => "dashboard",
        Act::Sync => "sync",
        Act::Pause => "pause",
        Act::Mount => "mount",
        Act::Unmount => "unmount",
        Act::Retry => "retry",
        Act::Change => "change_node",
        Act::Archive => "archive",
    }
}

const ACTS: [Act; 9] =
    [Act::Files, Act::Dash, Act::Sync, Act::Pause, Act::Mount, Act::Unmount, Act::Retry, Act::Change, Act::Archive];

/// Commandes demandées par une action de la page.
fn command(view: &View, name: &str, v: &Value) -> Result<Vec<Cmd>, String> {
    let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default();
    let archived = || archived_dir(&view.archived, text("dossier")).ok_or("cette identité archivée n'est plus dans la liste");
    if let Some(a) = ACTS.into_iter().find(|a| action_name(*a) == name) {
        let key = text("identité").parse().map_err(|_| "identité inconnue")?;
        return Ok(vec![Cmd::Ident(key, a)]);
    }
    Ok(vec![match name {
        "add" => Cmd::Add,
        "restore" => Cmd::Restore(archived()?),
        "purge" => {
            if v.get("je confirme") != Some(&Value::Bool(true)) {
                return Err("cochez « je confirme » pour supprimer définitivement cette identité".into());
            }
            Cmd::Purge(archived()?)
        }
        "autostart" => Cmd::Autostart(!view.autostart),
        "language" => Cmd::Lang(Lang::parse(&text("langue de S3m").to_lowercase()).ok_or("langue inconnue")?),
        "logs" => Cmd::Logs,
        "quit" => Cmd::Quit,
        _ => return Err(format!("action inconnue : {name}")),
    }])
}

fn status(v: &View) -> Value {
    let many = v.idents.len() > 1;
    let idents: Vec<Value> = v
        .idents
        .iter()
        .map(|id| {
            let actions: Vec<Value> = Act::offered(id.phase, many)
                .into_iter()
                .map(|a| {
                    let mut o = json!({ "nom": action_name(a), "libellé": a.label(id), "valeurs": { "identité": id.key.to_string() } });
                    if !matches!(a, Act::Files | Act::Dash) {
                        o["style"] = json!("secondary");
                    }
                    let confirm = match a {
                        Act::Change => "Changer de Nœud ? Cette identité s'arrête puis l'assistant s'ouvre ; votre identité est conservée, les autres continuent.",
                        Act::Archive => "Archiver cette identité ? Elle s'arrête sur cet ordinateur. Rien n'est effacé : vous pourrez la réactiver.",
                        _ => return o,
                    };
                    o["confirmer"] = json!(confirm);
                    o
                })
                .collect();
            json!({
                "identité": id.name,
                "état": id.text,
                "fichiers": match (&id.files, id.phase) {
                    (Some(f), _) => f.as_str(),
                    (None, Phase::Running) => "dans le navigateur",
                    _ => "—",
                },
                "_actions": actions,
            })
        })
        .collect();
    let archived: Vec<Value> = v
        .archived
        .iter()
        .map(|a| {
            let (name, dir) = (archived_name(a), dir_name(&a.dir));
            json!({
                "identité": name,
                "archivée": format!("le {}", crate::identities::date_fr(a.retired_at)),
                "_actions": [
                    { "nom": "restore", "libellé": "Réactiver", "valeurs": { "dossier": dir } },
                    { "nom": "purge", "libellé": "Supprimer définitivement…", "style": "danger", "panneau": {
                        "titre": "Supprimer définitivement une identité",
                        "contenu": { "identité": name },
                        "formulaires": [{
                            "nom": "purge", "libellé": "Supprimer définitivement", "style": "danger",
                            "texte": [
                                "Le dossier de cette identité est effacé, y compris sa phrase de récupération (24 mots). Seule cette phrase, si vous l'avez notée, permettra ensuite de retrouver l'accès à vos données.",
                                "Sans aucun appareil connecté sous cette identité, ses entrées dans l'annuaire du réseau S3m expirent au bout de 6 mois : restaurez-la avec sa phrase avant ce délai pour retrouver vos données.",
                                "Cette suppression est irréversible."
                            ],
                            "champs": ["je confirme"], "types": { "je confirme": "bool" }, "fixes": { "dossier": dir }
                        }]
                    } }
                ]
            })
        })
        .collect();
    let langs: Vec<Value> = Lang::ALL.iter().map(|l| json!([code(*l), l.name()])).collect();
    let mut out = json!({
        "titre": if v.quitting { "S3m s'arrête" } else { "S3m — mes identités" },
        "mes identités": {
            "_contenu": idents,
            "_formulaires": [{ "nom": "add", "libellé": "Ajouter une identité…", "style": "secondary", "champs": [] }],
        },
    });
    if !archived.is_empty() {
        out["identités archivées"] = json!(archived);
    }
    out["réglages de S3m"] = json!({
        "_contenu": { "démarrer avec la session": if v.autostart { "oui" } else { "non" } },
        "_note": if v.icon == Some(false) {
            json!("Votre bureau n'affiche pas l'icône de S3m (sous GNOME, elle demande l'extension AppIndicator). Pour retrouver cette page, lancez S3m à nouveau.")
        } else { Value::Null },
        "_formulaires": [
            { "nom": "autostart", "libellé": if v.autostart { "Ne plus démarrer avec la session" } else { "Démarrer avec la session" }, "style": "secondary", "champs": [] },
            { "nom": "language", "libellé": "Enregistrer", "champs": ["langue de S3m"], "types": { "langue de S3m": "choix" },
              "options": { "langue de S3m": langs }, "valeurs": { "langue de S3m": code(v.lang) } },
            { "nom": "logs", "libellé": "Ouvrir les journaux", "style": "secondary", "champs": [] },
            { "nom": "quit", "libellé": "Quitter S3m", "style": "secondary", "champs": [],
              "confirmer": "Quitter S3m ? Vos fichiers ne seront plus accessibles sur cet ordinateur jusqu'au prochain lancement." },
        ],
    });
    out["actions"] = json!([]);
    out
}
