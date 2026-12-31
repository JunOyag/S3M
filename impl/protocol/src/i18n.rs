//! Libellés en transit (`deploiement.packaging#langues`) : aucun texte
//! français ne sort des moteurs. Chaque texte connu du catalogue
//! (`connector/dashboard/i18n/`, généré dans `i18n_catalog.rs`) devient sa
//! clé anglaise, avec ses paramètres pour un modèle :
//! `⟦label.save⟧`, `⟦explorer.moved_n|{"n":"3"}⟧`. Le tableau de bord
//! l'affiche dans la langue choisie.

use serde_json::{Map, Value};

use crate::i18n_catalog::{ENGLISH, EXACT, KOREAN, TEMPLATES};

const OPEN: char = '⟦';
const CLOSE: char = '⟧';

/// Champs qui portent des identifiants ou des données, jamais traduits.
const SKIP: &[&str] = &[
    "nom", "champs", "valeurs", "fixes", "types", "unités", "options", "page", "page simple",
    "onglet", "chemin", "id", "_id", "version", "sections", "actions", "explorateurs", "libellés_champs",
    "visible_si", "scanner", "fichier", "accepte", "style", "clé", "ouverture", "_explorer", "à copier",
    "24 mots", "QR code", "QR code 2FA", "pages", "pages simples", "configurer", "onglets de sections",
    // Réglages d'une section : noms de sections, de lignes et de champs.
    "section", "remplace", "en_attente", "_liens",
    // Carte : catégorie d'un point, comparée par map.js.
    "kind",
    // Journal : toujours en anglais.
    "événement", "source",
    // Noms de buckets S3, choisis par l'utilisateur.
    "bucket", "buckets", "proposé",
];

fn exact(s: &str) -> Option<&'static str> {
    EXACT.binary_search_by(|(fr, _)| fr.cmp(&s)).ok().map(|i| EXACT[i].1)
}

/// Clé d'un texte exact, en acceptant la majuscule initiale changée.
fn exact_any(s: &str) -> Option<&'static str> {
    exact(s).or_else(|| {
        let mut c = s.chars();
        let first = c.next()?;
        let rest = c.as_str();
        let other: String = if first.is_uppercase() {
            first.to_lowercase().chain(rest.chars()).collect()
        } else {
            first.to_uppercase().chain(rest.chars()).collect()
        };
        exact(&other)
    })
}

/// Segments d'un modèle : littéraux et noms de paramètres, en alternance.
fn parse(t: &str) -> (Vec<&str>, Vec<String>) {
    let mut lits = Vec::new();
    let mut names = Vec::new();
    let mut rest = t;
    let mut n = 0;
    while let Some(a) = rest.find('{') {
        let Some(b) = rest[a..].find('}') else { break };
        lits.push(&rest[..a]);
        let inner = &rest[a + 1..a + b];
        let name = inner.split(':').next().unwrap_or("");
        names.push(if name.is_empty() {
            let x = n.to_string();
            n += 1;
            x
        } else {
            name.to_string()
        });
        rest = &rest[a + b + 1..];
    }
    lits.push(rest);
    (lits, names)
}

/// Valeurs des paramètres de `t` dans `s`, ou `None` si `s` n'en est pas une
/// instance. Chaque paramètre prend le plus court texte possible.
fn capture(t: &str, s: &str) -> Option<Vec<(String, String)>> {
    let (lits, names) = parse(t);
    if names.is_empty() {
        return None;
    }
    let first = lits[0];
    let last = lits[lits.len() - 1];
    if !s.starts_with(first) || !s.ends_with(last) || s.len() < first.len() + last.len() {
        return None;
    }
    let end = s.len() - last.len();
    let mut pos = first.len();
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let next = lits[i + 1];
        let value_end = if i + 1 == names.len() {
            if pos > end {
                return None;
            }
            end
        } else {
            pos + s[pos..end].find(next)?
        };
        out.push((name.clone(), s[pos..value_end].to_string()));
        pos = value_end + next.len();
    }
    Some(out)
}

fn marker(key: &str, params: Option<Map<String, Value>>) -> String {
    match params {
        None => format!("{OPEN}{key}{CLOSE}"),
        Some(p) => format!("{OPEN}{key}|{}{CLOSE}", Value::Object(p)),
    }
}

/// Clé d'un texte (exact ou modèle), `None` s'il n'est pas au catalogue.
/// Les paramètres d'un modèle sont eux-mêmes convertis.
pub fn keyify_str(s: &str) -> Option<String> {
    if s.contains(OPEN) {
        return None;
    }
    let t = s.trim();
    if t.is_empty() || !t.chars().any(|c| c.is_alphabetic()) {
        return None;
    }
    let (lead, trail) = (&s[..s.len() - s.trim_start().len()], &s[s.trim_end().len()..]);
    if let Some(k) = exact_any(t) {
        return Some(format!("{lead}{}{trail}", marker(k, None)));
    }
    // « le <instant Unix> » : date affichée dans la langue du lecteur.
    if let Some(n) = t.strip_prefix("le ").filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
        let mut p = Map::new();
        p.insert("0".into(), Value::String(n.into()));
        return Some(format!("{lead}{}{trail}", marker("date.on", Some(p))));
    }
    // Événement daté (« <instant Unix> réparation : … ») : l'instant reste
    // en tête, le texte est converti.
    if let Some((n, rest)) = t.split_once(' ') {
        if n.len() == 10 && n.bytes().all(|b| b.is_ascii_digit()) {
            if let Some(k) = keyify_str(rest) {
                return Some(format!("{lead}{n} {}{trail}", k.trim()));
            }
        }
    }
    for (tpl, key) in TEMPLATES {
        if let Some(vals) = capture(tpl, t) {
            // Unités (« {n} jour ») : paramètres numériques seulement, sinon
            // toute phrase finissant par « jour » serait prise pour une durée.
            if key.starts_with("unit.")
                && !vals.iter().all(|(_, v)| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || ".,  −-".contains(c)))
            {
                continue;
            }
            // Modèle très court à plusieurs paramètres (« {0} sur {1} ») :
            // paramètres courts seulement, sinon il avalerait toute phrase.
            let (lits, _) = parse(tpl);
            let literal: usize = lits.iter().map(|l| l.chars().filter(|c| !c.is_whitespace()).count()).sum();
            if vals.len() > 1 && literal < 12 && vals.iter().any(|(_, v)| v.chars().count() > 40) {
                continue;
            }
            let mut p = Map::new();
            for (n, v) in vals {
                let v = keyify_str(&v).unwrap_or(v);
                p.insert(n, Value::String(v));
            }
            return Some(format!("{lead}{}{trail}", marker(key, Some(p))));
        }
    }
    None
}

/// Convertit en clés tous les textes d'un état ou d'une réponse, sauf les
/// identifiants et les données (`SKIP`).
pub fn keyify(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let Some(k) = keyify_str(s) {
                *s = k;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(keyify),
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if !SKIP.contains(&k.as_str()) {
                    keyify(x);
                }
            }
        }
        _ => {}
    }
}

/// Texte français d'un texte à clés (notifications du système, journaux
/// locaux) : chaque `⟦clé|paramètres⟧` est remplacé par son modèle.
pub fn render_fr(s: &str) -> String {
    render(s, &|key| EXACT.iter().chain(TEMPLATES.iter()).find(|(_, k)| *k == key).map(|(f, _)| *f))
}

/// Texte anglais d'un texte français du catalogue (inchangé sinon) : les
/// journaux sont toujours en anglais.
pub fn english(s: &str) -> String {
    render(&keyed(s), &|key| ENGLISH.binary_search_by(|(k, _)| k.cmp(&key)).ok().map(|i| ENGLISH[i].1))
}

/// Remplace chaque `⟦clé|paramètres⟧` par le modèle que rend `text`.
fn render(s: &str, text: &dyn Fn(&str) -> Option<&'static str>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find(OPEN) {
        out.push_str(&rest[..a]);
        let after = &rest[a + OPEN.len_utf8()..];
        // Fin du marqueur : le premier `⟧` hors des paramètres imbriqués.
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in after.char_indices() {
            if c == OPEN {
                depth += 1;
            } else if c == CLOSE {
                if depth == 0 {
                    end = Some(i);
                    break;
                }
                depth -= 1;
            }
        }
        let Some(e) = end else {
            out.push_str(&rest[a..]);
            return out;
        };
        let body = &after[..e];
        let (key, params) = match body.split_once('|') {
            Some((k, p)) => (k, serde_json::from_str::<Map<String, Value>>(p).unwrap_or_default()),
            None => (body, Map::new()),
        };
        let t = text(key).unwrap_or(key);
        let (lits, names) = parse(t);
        for (i, lit) in lits.iter().enumerate() {
            out.push_str(lit);
            if let Some(n) = names.get(i) {
                let v = params.get(n).and_then(Value::as_str).unwrap_or("");
                out.push_str(&render(v, text));
            }
        }
        rest = &after[e + CLOSE.len_utf8()..];
    }
    out.push_str(rest);
    out
}

/// Textes encore en français après `keyify` (contrôle des tests) : hors
/// marqueurs, présence d'une lettre accentuée ou d'un mot français courant.
pub fn french_leftovers(v: &Value) -> Vec<String> {
    const WORDS: &[&str] = &[
        "le", "la", "les", "des", "du", "un", "une", "et", "est", "pas", "vos", "votre", "vous", "aucun",
        "aucune", "sur", "dans", "pour", "avec", "sans", "fichiers", "en", "au", "aux", "ce", "cette", "ou",
    ];
    fn strip(s: &str) -> String {
        let mut out = String::new();
        let mut depth = 0usize;
        for c in s.chars() {
            match c {
                OPEN => depth += 1,
                CLOSE => depth = depth.saturating_sub(1),
                _ if depth == 0 => out.push(c),
                _ => {}
            }
        }
        out
    }
    fn french(s: &str) -> bool {
        let t = strip(s);
        if !t.trim().contains(' ') && !t.chars().any(|c| "éèêàçùôîœ«»".contains(c)) {
            return false;
        }
        t.chars().any(|c| "éèêàçùôîœ«»".contains(c))
            // Découpage aux non-alphanumériques : « LE4Y », groupe d'une
            // empreinte tirée au hasard, n'est pas le mot « le ».
            || t.split(|c: char| !c.is_alphanumeric()).any(|w| WORDS.contains(&w.to_lowercase().as_str()) && w.len() > 1)
    }
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) if french(s) => out.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            Value::Object(m) => {
                for (k, x) in m {
                    if !SKIP.contains(&k.as_str()) {
                        walk(x, out);
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut out);
    out.sort();
    out.dedup();
    out
}

/// Contrôle des tests : après `keyify`, aucun texte français ne reste.
pub fn assert_no_french(v: &Value) {
    let mut k = v.clone();
    keyify(&mut k);
    let left = french_leftovers(&k);
    for l in &left {
        eprintln!("RESTE {l}");
    }
    assert!(left.is_empty(), "{} texte(s) français en transit", left.len());
}

/// Texte converti s'il est au catalogue, sinon inchangé.
pub fn keyed(s: &str) -> String {
    keyify_str(s).unwrap_or_else(|| s.to_string())
}

/// Langue d'affichage (`deploiement.packaging#langues`) : anglais par défaut.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    Fr,
    #[default]
    En,
    Ko,
}

impl Lang {
    pub const ALL: [Lang; 3] = [Lang::Fr, Lang::En, Lang::Ko];

    /// Code ISO 639-1 : `fr`, `en`, `ko`.
    pub fn code(self) -> &'static str {
        match self {
            Lang::Fr => "fr",
            Lang::En => "en",
            Lang::Ko => "ko",
        }
    }

    /// Nom de la langue dans cette langue (sélecteurs).
    pub fn name(self) -> &'static str {
        match self {
            Lang::Fr => "Français",
            Lang::En => "English",
            Lang::Ko => "한국어",
        }
    }

    /// Code saisi (`fr`, `en`, `ko`, sans casse), `None` sinon.
    pub fn parse(s: &str) -> Option<Lang> {
        let s = s.trim().to_ascii_lowercase();
        Lang::ALL.into_iter().find(|l| l.code() == s)
    }

    fn index(self) -> u8 {
        self as u8
    }
}

static UI_LANG: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

/// Langue d'affichage du processus : console (`--lang`), et pour S3m menu,
/// notifications et tableau de bord sans choix du navigateur.
pub fn set_ui_lang(l: Lang) {
    UI_LANG.store(l.index(), std::sync::atomic::Ordering::Relaxed);
}

pub fn ui_lang() -> Lang {
    match UI_LANG.load(std::sync::atomic::Ordering::Relaxed) {
        0 => Lang::Fr,
        2 => Lang::Ko,
        _ => Lang::En,
    }
}

/// Retire `--lang <code>` (ou `--lang=<code>`) des arguments
/// (`deploiement.packaging#langue-console`) ; `None` sans option.
pub fn take_lang_arg(args: &mut Vec<String>) -> Result<Option<Lang>, String> {
    let mut out = None;
    let mut i = 0;
    while i < args.len() {
        let v = if let Some(v) = args[i].strip_prefix("--lang=") {
            let v = v.to_string();
            args.remove(i);
            v
        } else if args[i] == "--lang" {
            let v = args.get(i + 1).cloned().unwrap_or_default();
            args.drain(i..(i + 2).min(args.len()));
            v
        } else {
            i += 1;
            continue;
        };
        out = Some(Lang::parse(&v).ok_or_else(|| format!("--lang : langue inconnue « {v} » (fr, en ou ko)"))?);
    }
    Ok(out)
}

/// Texte français du catalogue (ou texte à clés) dans la langue `lang` ;
/// un texte hors catalogue reste tel quel.
pub fn localize(s: &str, lang: Lang) -> String {
    let k = keyed(s);
    match lang {
        Lang::Fr => render_fr(&k),
        Lang::En => render(&k, &|key| lookup(ENGLISH, key)),
        Lang::Ko => render(&k, &|key| lookup(KOREAN, key).or_else(|| lookup(ENGLISH, key))),
    }
}

/// Texte dans la langue du processus ([`ui_lang`]).
pub fn tr(s: &str) -> String {
    localize(s, ui_lang())
}

fn lookup(table: &'static [(&'static str, &'static str)], key: &str) -> Option<&'static str> {
    table.binary_search_by(|(k, _)| k.cmp(&key)).ok().map(|i| table[i].1)
}
