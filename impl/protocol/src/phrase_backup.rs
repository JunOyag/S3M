//! Sauvegarde de la phrase de récupération
//! (`deploiement.packaging#sauvegarde-phrase`) : sections, bandeau, fiche à
//! imprimer et actions communes au Connecteur et au Nœud.

use std::sync::Mutex;

use serde_json::{json, Value};

use crate::phrase_history::{History, Kind, Status};
use crate::phrase_proof::{self, ProofError, State};
use crate::presence::Answer;

pub const SHOW: &str = "phrase_show";
pub const VERIFY: &str = "phrase_verify";
pub const VERIFY_WHOLE: &str = "phrase_verify_whole";
pub const REMINDER: &str = "phrase_reminder";
pub const ACTIONS: &[&str] = &[SHOW, VERIFY, VERIFY_WHOLE, REMINDER];

/// Réponse à « Reconnaissez-vous tous ces affichages ? » : `oui` ou `non`.
pub const RECOGNIZED: &str = "affichages reconnus";
const PHRASE_FIELD: &str = "phrase de récupération";

/// Sections (phrase, historique) de chaque propriétaire.
pub const SECTIONS_USER: (&str, &str) = ("ma phrase de récupération", "historique de ma phrase");
pub const SECTIONS_NODE: (&str, &str) = ("phrase de récupération du Nœud", "historique de la phrase du Nœud");

/// Fermeture de la fenêtre qui montre la phrase (s).
pub const SHOWN_S: u64 = 120;
/// Rappel après la dernière vérification (s).
pub const REMIND_S: u64 = 365 * 86_400;

/// À qui est la phrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    User,
    Node,
}

impl Owner {
    pub fn sections(self) -> (&'static str, &'static str) {
        match self {
            Self::User => SECTIONS_USER,
            Self::Node => SECTIONS_NODE,
        }
    }

    /// Page de ces sections : mode expert, mode simple.
    fn page(self) -> (&'static str, &'static str) {
        match self {
            Self::User => ("securite", "compte"),
            Self::Node => ("securite", "securite"),
        }
    }

    /// Que faire, selon l'état de la phrase.
    fn advice(self, s: Status) -> &'static str {
        match (s, self) {
            (Status::ToVerify, _) => "Recopiez les 24 mots à la main sur la fiche, puis vérifiez-les. Jusque-là, vous pouvez les revoir.",
            (Status::Verified(_), Self::User) => "S3m ne l'affiche plus. Papier perdu ou volé : changez d'identité (page « Mon compte », « Identité compromise »).",
            (Status::Verified(_), Self::Node) => "S3m ne l'affiche plus. Papier perdu ou volé : préparez le remplacement de ce Nœud (page « Sécurité »).",
            (Status::Doubted(_), Self::User) => "Quelqu'un a peut-être lu vos 24 mots : changez d'identité (page « Mon compte », « Identité compromise »). Si vous vous êtes trompé, vérifiez la phrase de nouveau.",
            (Status::Doubted(_), Self::Node) => "Quelqu'un a peut-être lu ces 24 mots : préparez le remplacement de ce Nœud (page « Sécurité »). Si vous vous êtes trompé, vérifiez la phrase de nouveau.",
            (Status::Lost(_), Self::User) => "La phrase n'est plus affichée : vérifiez-la avec votre papier. Si vous ne l'avez pas notée, changez d'identité (page « Mon compte », « Identité compromise »).",
            (Status::Lost(_), Self::Node) => "La phrase n'est plus affichée : vérifiez-la avec votre papier. Si vous ne l'avez pas notée, préparez le remplacement de ce Nœud (page « Sécurité »).",
        }
    }
}

/// Saisie d'une phrase notée (identité à reprendre, phrase à ressaisir) : un
/// bouton ouvre la grille, que la phrase collée remplit d'un coup. `submit` :
/// bouton qui envoie les mots à l'action `name`.
pub fn typed(name: &str, submit: &str) -> Value {
    const OPEN: &str = "Saisir les 24 mots";
    json!({ "nom": name, "libellé": OPEN, "panneau": { "titre": OPEN, "formulaires": [{
        "nom": name, "libellé": submit, "champs": [PHRASE_FIELD], "annuler": true, "coller": true, "court": 12,
        "types": { PHRASE_FIELD: "mots" }, "cases": { PHRASE_FIELD: phrase_proof::PHRASE_WORDS },
        "texte": [
            "Chaque mot dans sa case. Dès la 2e lettre, une liste propose les mots possibles ; à la 4e, le mot se complète. Espace passe à la case suivante.",
            "Vous pouvez aussi coller toute la phrase d'un coup, dans n'importe quelle case.",
        ] }] } })
}

/// Une phrase, son historique et les essais de vérification.
pub struct Backup<'a> {
    pub owner: Owner,
    pub history: &'a Mutex<History>,
    pub tries: &'a Mutex<State>,
    pub phrase: &'a str,
}

impl Backup<'_> {
    /// Ajoute les deux sections à l'état de la page, qui ne contient jamais
    /// les mots. `device` nomme un appareil (vide : colonne sans objet) ;
    /// `sheet` : ce que la fiche à imprimer rappelle.
    pub fn show_in(&self, v: &mut Value, now: u64, device: &dyn Fn(&[u8; 16]) -> String, sheet: &[(&str, String)]) {
        let h = self.history.lock().unwrap();
        let locked = self.tries.lock().unwrap().locked_minutes(now);
        let (section, history) = self.owner.sections();
        v[section] = self.section(&h, locked, sheet);
        v[history] = h
            .events()
            .iter()
            .rev()
            .map(|e| {
                let mut row = json!({ "date": e.at, "opération": e.kind.label() });
                let name = device(&e.device);
                if !name.is_empty() {
                    row["appareil"] = json!(name);
                }
                row
            })
            .collect();
    }

    fn section(&self, h: &History, locked: Option<u64>, sheet: &[(&str, String)]) -> Value {
        let state = match h.status() {
            Status::ToVerify => "⚠ pas encore vérifiée".to_string(),
            Status::Verified(t) => format!("✔ vérifiée le {t}"),
            Status::Doubted(t) => format!("⚠ affichage non reconnu, signalé le {t}"),
            Status::Lost(t) => format!("⚠ historique absent ou modifié, constaté le {t}"),
        };
        let (count, last) = h.shown().fold((0, 0), |(n, _), e| (n + 1, e.at));
        let mut forms = Vec::new();
        if h.can_show() {
            forms.push(json!({ "nom": SHOW, "libellé": "Afficher ma phrase", "champs": [],
                "texte": "La fenêtre se ferme seule au bout de 2 minutes, et l'affichage est inscrit dans l'historique. Vérifiez que personne ne regarde votre écran." }));
        }
        match locked {
            Some(min) => forms.push(json!({ "libellé": "Vérifier ma phrase", "désactivé": ProofError::Locked(min).to_string() })),
            None => forms.extend(self.checks(h)),
        }
        forms.push(json!({ "libellé": "Imprimer la fiche", "style": "secondary", "imprimer": self.sheet(sheet) }));
        if matches!(h.status(), Status::Verified(_)) {
            forms.push(json!({ "nom": REMINDER, "style": "secondary", "champs": [], "fixes": { "rappel": !h.remind() },
                "libellé": if h.remind() { "Ne plus me le rappeler chaque année" } else { "Me le rappeler chaque année" } }));
        }
        json!({
            "_contenu": {
                "état": state,
                "que faire": self.owner.advice(h.status()),
                "affichages": if count == 0 { "aucun".to_string() } else { format!("{count}, le dernier le {last}") },
            },
            "_note": "Gardez deux exemplaires sur papier, dans deux lieux différents. Jamais en photo, par courriel, dans un espace en ligne ni dans S3m.",
            "_formulaires": forms,
        })
    }

    /// Les deux vérifications, chacune dans son panneau.
    fn checks(&self, h: &History) -> [Value; 2] {
        let asked = h.shown().next().is_some();
        let form = |name: &str, label: &str, text: &str, fields: &[&str], proof: bool| {
            let mut fields = fields.to_vec();
            if asked {
                fields.push(RECOGNIZED);
            }
            let mut f = json!({ "nom": name, "libellé": "Vérifier", "champs": fields, "annuler": true, "texte": text,
                "types": { PHRASE_FIELD: "mots", RECOGNIZED: "choix" },
                "cases": { PHRASE_FIELD: phrase_proof::word_count(self.phrase) }, "coller": true,
                "libellés": { RECOGNIZED: "Reconnaissez-vous tous les affichages de l'historique ?" },
                "options": { RECOGNIZED: [["", "Choisissez…"], ["oui", "Oui, c'était moi à chaque fois"], ["non", "Non, au moins un n'est pas de moi"]] },
                "formats": { RECOGNIZED: { "regexp": "^(oui|non)$", "erreur": "Dites si vous reconnaissez tous les affichages" } } });
            if proof {
                f["preuve_phrase"] = json!(true);
            }
            json!({ "nom": name, "libellé": label, "panneau": { "titre": label, "formulaires": [f] } })
        };
        let mut whole = form(
            VERIFY_WHOLE,
            "Vérifier les 24 mots",
            "Saisissez les 24 mots depuis votre papier, chacun dans sa case. Dès la 2e lettre, une liste propose les mots possibles ; à la 4e, le mot se complète. Espace passe à la case suivante. S3m repère aussi une faute de copie.",
            &[PHRASE_FIELD],
            false,
        );
        whole["style"] = json!("secondary");
        [form(VERIFY, "Vérifier 4 mots", "S3m va vous demander 4 mots au hasard. Prenez votre papier.", &[], true), whole]
    }

    fn sheet(&self, rows: &[(&str, String)]) -> Value {
        let (title, steps) = match self.owner {
            Owner::User => (
                "S3m : phrase de récupération",
                json!([
                    "Installez S3m sur un ordinateur, puis lancez-le.",
                    "Choisissez « J'ai déjà une identité S3m » et saisissez les 24 mots dans l'ordre.",
                    "S3m retrouve votre Nœud et vos fichiers.",
                ]),
            ),
            Owner::Node => (
                "S3m : phrase de récupération du Nœud",
                json!([
                    "Installez le Nœud S3m sur une machine, puis lancez-le.",
                    "Choisissez « Identité existante (restauration) » et saisissez les 24 mots dans l'ordre.",
                    "Le Nœud retrouve ses données chez ses partenaires.",
                ]),
            ),
        };
        json!({
            "titre": title,
            "lignes": rows,
            "consigne": "Recopiez chaque mot à la main, à sa place.",
            "cases": phrase_proof::word_count(self.phrase),
            "étapes": steps,
            "conseils": [
                "Gardez deux exemplaires, dans deux lieux différents.",
                "Pas de photo, de courriel ni d'espace en ligne : qui lit ces mots accède à tout.",
                "Une fiche par phrase. Ne la coupez pas en deux : perdre une moitié suffit à tout perdre.",
                "Si un proche doit pouvoir s'en servir, laissez-la dans une enveloppe fermée.",
            ],
        })
    }

    /// Ouvre la grille : 4 positions tirées au hasard
    /// ([`phrase_proof::OPEN_ACTION`]).
    pub fn open(&self, now: u64) -> Result<Value, String> {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
        let words = phrase_proof::word_count(self.phrase);
        let p = self.tries.lock().unwrap().open(&r, words, now).map_err(|e| e.to_string())?;
        Ok(phrase_proof::opened(&p, words))
    }

    /// Exécute une des [`ACTIONS`]. `ask` demande le code de la session.
    pub fn act(&self, name: &str, v: &Value, now: &dyn Fn() -> u64, ask: &dyn Fn(&str) -> Answer) -> Result<Value, String> {
        match name {
            SHOW => self.show(now, ask),
            VERIFY | VERIFY_WHOLE => {
                let recognized = self.recognized(v)?;
                let wrong = {
                    let mut t = self.tries.lock().unwrap();
                    match name {
                        VERIFY => t.verify(self.phrase, &|p| phrase_proof::answer_of(v, p), now()).map(|()| Vec::new()),
                        _ => t.verify_whole(self.phrase, v.get(PHRASE_FIELD).and_then(Value::as_str).unwrap_or_default(), now()),
                    }
                    .map_err(|e| e.to_string())?
                };
                self.verified(recognized, wrong, now())
            }
            REMINDER => {
                let on = v.get("rappel").and_then(Value::as_bool).unwrap_or(true);
                self.history.lock().unwrap().set_remind(on).map_err(|e| e.to_string())?;
                Ok(json!({ "ok": true, "message": if on { "Rappel activé" } else { "Rappel désactivé" } }))
            }
            _ => Err(format!("action inconnue : {name}")),
        }
    }

    fn show(&self, now: &dyn Fn() -> u64, ask: &dyn Fn(&str) -> Answer) -> Result<Value, String> {
        let allowed = |h: &History| match h.can_show() {
            true => Ok(()),
            false => Err("cette phrase n'est plus affichée : lisez-la sur votre papier".to_string()),
        };
        allowed(&self.history.lock().unwrap())?;
        // Sans verrou : la réponse peut prendre du temps.
        if let Answer::Refused(e) = ask("Afficher la phrase de récupération") {
            return Err(format!("phrase non affichée : {e}"));
        }
        let mut h = self.history.lock().unwrap();
        allowed(&h)?;
        h.add(Kind::Shown, now()).map_err(|e| format!("phrase non affichée : l'historique ne peut pas être écrit ({e})"))?;
        Ok(json!({ "ok": true, "message": "Affichage inscrit dans l'historique", "révéler": reveal("Votre phrase de récupération", self.phrase) }))
    }

    /// Réponse à la question sur les affichages, exigée s'il y en a eu.
    fn recognized(&self, v: &Value) -> Result<bool, String> {
        match v.get(RECOGNIZED).and_then(Value::as_str) {
            Some("oui") => Ok(true),
            Some("non") => Ok(false),
            _ if self.history.lock().unwrap().shown().next().is_none() => Ok(true),
            _ => Err("dites si vous reconnaissez tous les affichages".into()),
        }
    }

    fn verified(&self, recognized: bool, wrong: Vec<(u8, String)>, now: u64) -> Result<Value, String> {
        let mut h = self.history.lock().unwrap();
        h.add(Kind::Verified, now).map_err(|e| e.to_string())?;
        let message = if recognized {
            "Phrase vérifiée : S3m ne l'affichera plus"
        } else {
            h.add(Kind::Doubted, now).map_err(|e| e.to_string())?;
            self.owner.advice(h.status())
        };
        let mut r = json!({ "ok": true, "message": message });
        if !wrong.is_empty() {
            let mut text: Vec<String> = wrong.iter().map(|(n, w)| format!("Le mot {n} est « {w} ».")).collect();
            text.push("Corrigez chaque exemplaire.".into());
            r["révéler"] = json!({ "titre": "Phrase reconnue, avec une erreur de copie", "texte": text, "fermer": "J'ai corrigé mon papier" });
        }
        Ok(r)
    }
}

/// État envoyé à un autre ordinateur : ni affichage ni vérification, réservés
/// au tableau de bord local.
pub fn strip_remote(v: &mut Value, owner: Owner) {
    let Some(s) = v.get_mut(owner.sections().0).filter(|s| s.is_object()) else { return };
    if let Some(forms) = s["_formulaires"].as_array_mut() {
        forms.retain(|f| f.get("imprimer").is_some());
    }
    s["_note"] = json!("Affichage et vérification : sur le tableau de bord du Nœud lui-même, pas à distance.");
}

/// Fenêtre qui montre une phrase encore à vérifier.
pub fn reveal(title: &str, phrase: &str) -> Value {
    json!({
        "titre": title,
        "texte": [
            "Recopiez les 24 mots à la main, dans l'ordre. Ne les photographiez pas.",
            "Vérifiez-les ensuite : S3m ne les affichera plus.",
        ],
        "24 mots": phrase.trim(),
        "revoir": true,
        "fermer": "Fermer",
        "fermer après": SHOWN_S,
    })
}

/// Bandeau : phrase à vérifier, affichage douteux, historique perdu, ou
/// rappel annuel.
pub fn banner(owner: Owner, h: &History, now: u64) -> Option<Value> {
    let (level, text, detail, button) = match h.status() {
        Status::ToVerify => (
            "info",
            "Votre phrase de récupération n'est pas encore vérifiée",
            match owner {
                Owner::User => "Ses 24 mots sont le seul moyen de retrouver vos fichiers si vous perdez tous vos appareils. Notez-les sur papier, puis vérifiez-les : deux minutes suffisent.".to_string(),
                Owner::Node => "Ses 24 mots sont le seul moyen de reconstruire ce Nœud si sa machine est perdue. Notez-les sur papier, puis vérifiez-les : deux minutes suffisent.".to_string(),
            },
            "Vérifier maintenant",
        ),
        Status::Doubted(t) => (
            "critique",
            "Un affichage de votre phrase de récupération n'a pas été reconnu",
            match owner {
                Owner::User => format!("Vous l'avez signalé le {t}. Si quelqu'un a lu vos 24 mots, il peut accéder à vos fichiers : changez d'identité."),
                Owner::Node => format!("Vous l'avez signalé le {t}. Si quelqu'un a lu vos 24 mots, il peut agir à la place de ce Nœud : préparez son remplacement."),
            },
            "Voir l'historique",
        ),
        Status::Lost(_) => (
            "critique",
            "L'historique de votre phrase de récupération est absent ou modifié",
            "S3m ne sait plus si elle a été affichée ni vérifiée, et ne l'affiche donc plus. Vérifiez-la avec votre papier.".to_string(),
            "Vérifier maintenant",
        ),
        Status::Verified(t) if h.remind() && now >= t + REMIND_S => (
            "info",
            "Votre phrase de récupération est-elle toujours en lieu sûr ?",
            format!("Dernière vérification : le {t}. Retrouvez votre papier et vérifiez-la."),
            "Vérifier maintenant",
        ),
        Status::Verified(_) => return None,
    };
    let (page, simple) = owner.page();
    Some(json!({ "niveau": level, "texte": text, "détail": detail, "page": page, "page simple": simple, "bouton": button,
        "montrer": owner.sections().0 }))
}
