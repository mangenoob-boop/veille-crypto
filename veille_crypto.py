# -*- coding: utf-8 -*-
"""
Veille crypto MODS v2 - agent de veille en LECTURE SEULE (aucun accès à un compte, aucun ordre).
1. Nouveaux tokens (DexScreener) + anti-arnaque (GoPlus) + note /10
2. Suivi des signaux à 24 h et 72 h -> mesure si les notes visent juste
3. Mes cryptos (liste perso) : alertes sur gros mouvements + actus qui les citent
4. Actus filtrées (listings, piratages, ETF/SEC...) + tendances CoinGecko
5. Résumé chaque matin + bilan chaque dimanche
Alertes sur le téléphone via ntfy. Ce n'est pas un conseil en investissement.

Lancement : LANCER_VEILLE.bat (boucle)  |  python veille_crypto.py --once  |  --test
"""
import json, sys, time, csv, re, secrets, os
import urllib.request, urllib.parse, urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / 'config.json'
STATE = ROOT / 'etat_vu.json'
SUIVI = ROOT / 'suivi_signaux.json'
JOURNAL = ROOT / 'journal_signaux.csv'
JOURNAL_SUIVI = ROOT / 'journal_suivi.csv'
LOG = ROOT / 'journal_veille.txt'
PORTEF = ROOT / 'portefeuille_fictif.json'
JOURNAL_PF = ROOT / 'journal_portefeuille.csv'
UA = {'User-Agent': 'Mozilla/5.0 (veille-crypto-mods)', 'Accept': 'application/json'}
GOPLUS_CHAIN = {'ethereum': '1', 'bsc': '56', 'base': '8453', 'arbitrum': '42161', 'polygon': '137', 'solana': None}
PAUSE_FLUX = {}  # flux en pause après un refus (429)


# ---------- outils ----------
def log(msg):
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {msg}"
    print(line)
    with LOG.open('a', encoding='utf-8') as f:
        f.write(line + '\n')


def get_json(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8'))


def get_text(url, timeout=20):
    req = urllib.request.Request(url, headers={'User-Agent': UA['User-Agent']})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode('utf-8', errors='replace')


def load(path, default):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return default


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')


def fnum(x, default=0.0):
    try:
        return float(x)
    except Exception:
        return default


def write_csv(path, header, row):
    new = not path.exists()
    with path.open('a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, delimiter=';')
        if new:
            w.writerow(header)
        w.writerow(row)


def read_csv(path):
    if not path.exists():
        return []
    with path.open(encoding='utf-8-sig') as f:
        return list(csv.DictReader(f, delimiter=';'))


def lien_fr(cfg, url):
    """Ouvre la page déjà traduite en français (Google Traduction) si la traduction auto est active."""
    if not cfg.get('traduction_auto') or not url or '/fr/' in url or 'translate.google' in url:
        return url
    return 'https://translate.google.com/translate?sl=auto&tl=fr&u=' + urllib.parse.quote(url, safe='')


# ---------- notifications ----------
def notify(cfg, title, message, priority=3, tags=None, click=None):
    topic = cfg.get('ntfy_topic', '').strip()
    if not topic or cfg.get('mode_essai_sans_envoi'):
        log(f"[SANS ENVOI] {title} | {message}")
        return
    body = {'topic': topic, 'title': title[:250], 'message': message[:3500], 'priority': int(priority)}
    if tags:
        body['tags'] = tags
    if click:
        body['click'] = lien_fr(cfg, click)
    req = urllib.request.Request(cfg.get('ntfy_serveur', 'https://ntfy.sh').rstrip('/'),
                                 data=json.dumps(body).encode('utf-8'),
                                 headers={'Content-Type': 'application/json', 'User-Agent': UA['User-Agent']})
    for essai in range(3):  # la connexion peut être coupée par moments : on réessaie
        try:
            urllib.request.urlopen(req, timeout=20).read()
            break
        except Exception as e:
            if essai == 2:
                log(f"ntfy ÉCHEC après 3 essais : {e}")
            else:
                time.sleep(4)
    if priority >= 5 and cfg.get('bip_pc') and sys.platform == 'win32':
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        except Exception:
            pass


def journal(kind, name, score, detail, url):
    write_csv(JOURNAL, ['date', 'type', 'nom', 'note', 'detail', 'lien'],
              [f"{datetime.now():%Y-%m-%d %H:%M}", kind, name, score, detail, url])


# ---------- sécurité (anti-arnaque) ----------
def goplus(chain, address):
    if chain not in GOPLUS_CHAIN:
        return None, 1, ['chaîne non vérifiable']
    try:
        if GOPLUS_CHAIN[chain] is None:
            url = 'https://api.gopluslabs.io/api/v1/solana/token_security?contract_addresses=' + address
        else:
            url = f"https://api.gopluslabs.io/api/v1/token_security/{GOPLUS_CHAIN[chain]}?contract_addresses={address}"
        res = get_json(url).get('result') or {}
        data = res.get(address) or res.get(address.lower()) or (next(iter(res.values())) if res else None)
        if not data:
            return None, 1, ['non vérifié']
    except Exception:
        return None, 1, ['vérification indisponible']

    def flag(k):
        v = data.get(k)
        if isinstance(v, dict):
            v = v.get('status')
        return str(v) == '1'

    raisons, malus = [], 0
    if flag('is_honeypot') or flag('cannot_sell_all'):
        return True, 10, ['impossible de revendre (honeypot)']
    sell_tax, buy_tax = fnum(data.get('sell_tax')), fnum(data.get('buy_tax'))
    if sell_tax > 0.10 or buy_tax > 0.10:
        raisons.append(f"taxes élevées (achat {buy_tax:.0%}, vente {sell_tax:.0%})"); malus += 3
    if flag('is_mintable') or flag('mintable'):
        raisons.append('création de tokens illimitée possible'); malus += 2
    if flag('owner_change_balance') or flag('balance_mutable_authority'):
        raisons.append('le propriétaire peut modifier les soldes'); malus += 4
    if flag('is_blacklisted') or flag('freezable'):
        raisons.append('blocage de portefeuilles possible'); malus += 2
    if data.get('is_open_source') is not None and str(data.get('is_open_source')) == '0':
        raisons.append('contrat non publié'); malus += 2
    holders = data.get('holders') or []
    if isinstance(holders, list) and holders:
        top = sum(fnum(h.get('percent')) for h in holders[:10] if str(h.get('is_contract', '0')) != '1')
        if top > 0.5:
            raisons.append(f"10 plus gros portefeuilles = {top:.0%} des tokens"); malus += 2
    nb = int(fnum(data.get('holder_count')))
    if nb:
        raisons.append(f"{nb} détenteurs")
    return (malus >= 6), malus, raisons or ['contrôles OK']


GT_NET = {'eth': 'ethereum', 'bsc': 'bsc', 'solana': 'solana', 'base': 'base', 'arbitrum': 'arbitrum', 'polygon_pos': 'polygon'}


def nouveaux_pools_geckoterminal(chaines, pages=1):
    """Pools créés dans les dernières minutes/heures (GeckoTerminal, gratuit) : les tokens les plus récents."""
    out, data = [], []
    for page in range(1, pages + 1):
        try:
            data += get_json(f'https://api.geckoterminal.com/api/v2/networks/new_pools?page={page}').get('data') or []
        except Exception as e:
            log(f"GeckoTerminal indisponible : {e}"); break
    for d in data:
        rel = d.get('relationships') or {}
        net = ((rel.get('network') or {}).get('data') or {}).get('id', '')
        base = ((rel.get('base_token') or {}).get('data') or {}).get('id', '')
        chain = GT_NET.get(net)
        if chain in chaines and '_' in base:
            out.append((chain, base.split('_', 1)[1]))
    return out


def best_pair(chain, addr):
    pairs = get_json(f"https://api.dexscreener.com/latest/dex/tokens/{addr}").get('pairs') or []
    pairs = [p for p in pairs if p.get('chainId') == chain]
    return max(pairs, key=lambda x: fnum((x.get('liquidity') or {}).get('usd'))) if pairs else None


# ---------- 1. nouveaux tokens ----------
def scan_nouveaux_tokens(cfg, seen):
    f = cfg['filtres_tokens']
    try:
        profils = get_json('https://api.dexscreener.com/token-profiles/latest/v1')
    except Exception as e:
        log(f"DexScreener indisponible : {e}"); return
    if isinstance(profils, dict):
        profils = profils.get('data') or []
    infos = {}
    for p in profils:
        if p.get('tokenAddress'):
            liens = [l.get('type') or l.get('label', '') for l in (p.get('links') or [])]
            infos[(p.get('chainId'), p.get('tokenAddress'))] = {'liens': [str(x).lower() for x in liens], 'boost': 0}
    try:
        boosts = get_json('https://api.dexscreener.com/token-boosts/latest/v1')
        boosts = boosts.get('data') if isinstance(boosts, dict) else boosts
    except Exception:
        boosts = []
    for b in boosts or []:
        k = (b.get('chainId'), b.get('tokenAddress'))
        infos.setdefault(k, {'liens': [str(l.get('type') or l.get('label', '')).lower() for l in (b.get('links') or [])], 'boost': 0})
        infos[k]['boost'] = fnum(b.get('totalAmount') or b.get('amount'))
    candidats = [k for k in infos if k[0] in f['chaines']]
    candidats += nouveaux_pools_geckoterminal(f['chaines'], pages=cfg.get('pages_geckoterminal', 1))
    candidats = list(dict.fromkeys(c for c in candidats if f"tok:{c[0]}:{c[1]}" not in seen))[:40]
    suivi = load(SUIVI, {})
    for chain, addr in candidats:
        seen[f"tok:{chain}:{addr}"] = time.time()
        try:
            p = best_pair(chain, addr)
        except Exception:
            continue
        if not p:
            continue
        nom = f"{p['baseToken'].get('symbol', '?')} ({chain})"
        liq = fnum((p.get('liquidity') or {}).get('usd'))
        vol24 = fnum((p.get('volume') or {}).get('h24'))
        age_h = (time.time() * 1000 - fnum(p.get('pairCreatedAt'), time.time() * 1000)) / 3600000
        tx = (p.get('txns') or {}).get('h1') or {}
        buys, sells = fnum(tx.get('buys')), fnum(tx.get('sells'))
        ch1 = fnum((p.get('priceChange') or {}).get('h1'))
        if liq < f['liquidite_min_usd'] or age_h > f['age_max_heures']:
            continue
        arnaque, malus, raisons = goplus(chain, addr)
        url = p.get('url') or f"https://dexscreener.com/{chain}/{addr}"
        if arnaque:
            journal('ARNAQUE', nom, 0, '; '.join(raisons), url)
            if cfg.get('signaler_arnaques'):
                notify(cfg, f"⚠️ Arnaque probable : {nom}", '; '.join(raisons) + ' — à éviter.', 2, ['warning'], url)
            continue
        note = 3
        note += 2 if liq >= 5 * f['liquidite_min_usd'] else (1 if liq >= 2 * f['liquidite_min_usd'] else 0)
        note += 2 if liq and vol24 / liq >= 2 else (1 if liq and vol24 / liq >= 0.5 else 0)
        note += 1 if buys > sells * 1.3 and buys >= 30 else 0
        note += 1 if 0 < ch1 < 80 else 0
        note += 1 if age_h >= 2 else 0
        inf = infos.get((chain, addr), {'liens': [], 'boost': 0})
        m5 = fnum((p.get('priceChange') or {}).get('m5'))
        a_site = any(x in ('website', 'site') for x in inf['liens']) or bool((p.get('info') or {}).get('websites'))
        a_reseau = any(x in ('twitter', 'x', 'telegram', 'discord') for x in inf['liens']) or bool((p.get('info') or {}).get('socials'))
        if cfg.get('mode_competitif'):
            note += 1 if a_site and a_reseau else 0
            note += 1 if 2 <= m5 <= 30 and buys > sells else 0
            note -= 1 if not a_site and not a_reseau else 0
        bonus_txt = (' · site + réseaux' if a_site and a_reseau else (' · ni site ni réseaux' if not a_site and not a_reseau else '')) \
                    + (f" · promo payée ({inf['boost']:.0f})" if inf['boost'] else '') + (f" · 5 min : {m5:+.0f} %" if m5 else '')
        note = max(0, min(10, note - malus))
        detail = (f"liquidité {liq:,.0f} $ · volume 24 h {vol24:,.0f} $ · âge {age_h:.1f} h · "
                  f"1 h : {ch1:+.0f} %  achats {buys:.0f} / ventes {sells:.0f}{bonus_txt} · sécurité : {', '.join(raisons)}").replace(',', ' ')
        journal('NOUVEAU TOKEN', nom, note, detail, url)
        # mémorisé pour le contrôle à 24 h et 72 h
        suivi[f"{chain}:{addr}"] = {'nom': nom, 'chain': chain, 'addr': addr, 'note': note, 'url': url,
                                     't0': time.time(), 'prix0': fnum(p.get('priceUsd')), 'liq0': liq, 'faits': []}
        mise = pf_ouvrir(cfg, f"{chain}:{addr}", nom, note, fnum(p.get('priceUsd')), url)
        if note >= cfg['note_min_alerte']:
            notify(cfg, f"🆕 {nom} — note {note}/10", detail + mise, 5 if note >= cfg['note_alerte_urgente'] else 3,
                   ['new', 'chart_with_upwards_trend'], url)
    save(SUIVI, suivi)


# ---------- 2. suivi des signaux (24 h / 72 h) ----------
def suivre_signaux(cfg, seen):
    suivi = load(SUIVI, {})
    now = time.time()
    for key, s in list(suivi.items()):
        for h in (24, 72):
            if h in s['faits'] or now - s['t0'] < h * 3600:
                continue
            try:
                p = best_pair(s['chain'], s['addr'])
            except Exception:
                continue  # on retentera au prochain tour
            s['faits'].append(h)
            if not p:
                prix, liq, var, verdict = 0, 0, -100, 'disparu'
            else:
                prix, liq = fnum(p.get('priceUsd')), fnum((p.get('liquidity') or {}).get('usd'))
                var = (prix / s['prix0'] - 1) * 100 if s['prix0'] else 0
                if s['liq0'] and liq < 0.2 * s['liq0']:
                    verdict = 'liquidité retirée (rug)'
                elif var >= 50:
                    verdict = 'forte hausse'
                elif var >= 0:
                    verdict = 'hausse'
                elif var > -50:
                    verdict = 'baisse'
                else:
                    verdict = 'effondrement'
            write_csv(JOURNAL_SUIVI, ['date', 'nom', 'note', 'apres', 'variation_%', 'liquidite', 'verdict', 'lien'],
                      [f"{datetime.now():%Y-%m-%d %H:%M}", s['nom'], s['note'], f"{h} h", f"{var:.0f}",
                       f"{liq:.0f}", verdict, s['url']])
        if 72 in s['faits'] or now - s['t0'] > 5 * 86400:
            suivi.pop(key, None)
    save(SUIVI, suivi)


def stats_par_note(jours=7):
    """Variation moyenne à 24 h / 72 h par tranche de note, sur les N derniers jours."""
    depuis = datetime.now() - timedelta(days=jours)
    tr = {}
    for r in read_csv(JOURNAL_SUIVI):
        try:
            if datetime.strptime(r['date'], '%Y-%m-%d %H:%M') < depuis:
                continue
        except Exception:
            continue
        n = int(fnum(r['note']))
        bande = '8-10' if n >= 8 else ('6-7' if n >= 6 else '0-5')
        tr.setdefault((bande, r['apres']), []).append(fnum(r['variation_%']))
    lignes = []
    for bande in ('8-10', '6-7', '0-5'):
        parts = []
        for h in ('24 h', '72 h'):
            v = tr.get((bande, h))
            if v:
                gagnants = sum(1 for x in v if x > 0)
                parts.append(f"{h} : {sum(v) / len(v):+.0f} % moy., {gagnants}/{len(v)} en hausse")
        if parts:
            lignes.append(f"• notes {bande} → " + ' | '.join(parts))
    return lignes


# ---------- 2b. portefeuille fictif ----------
def pf_load(cfg):
    pc = cfg.get('portefeuille_fictif', {})
    return load(PORTEF, {'cash': pc.get('capital_depart', 100.0), 'depart': pc.get('capital_depart', 100.0),
                         'ouvertes': {}, 'fermees': 0, 'debut': f"{datetime.now():%d/%m/%Y}"})


def pf_ouvrir(cfg, key, nom, note, prix, url):
    """Mise fictive sur un token bien noté (aucun argent réel)."""
    pc = cfg.get('portefeuille_fictif', {})
    if not pc.get('actif') or cfg.get('pas_de_mise') or note < pc.get('note_min', 8) or not prix:
        return ''
    pf = pf_load(cfg)
    mise = pc.get('mise_eur', 10.0)
    if key in pf['ouvertes'] or pf['cash'] < mise:
        return ''
    pf['cash'] -= mise
    pf['ouvertes'][key] = {'nom': nom, 'mise': mise, 'prix0': prix, 't0': time.time(), 'url': url, 'chain': key.split(':')[0],
                           'addr': key.split(':', 1)[1], 'valeur': mise}
    save(PORTEF, pf)
    write_csv(JOURNAL_PF, ['date', 'action', 'nom', 'mise_eur', 'valeur_eur', 'resultat_%', 'cash_eur'],
              [f"{datetime.now():%Y-%m-%d %H:%M}", 'MISE', nom, f"{mise:.2f}", f"{mise:.2f}", '0', f"{pf['cash']:.2f}"])
    return f"\n💶 Mise fictive : {mise:.0f} € (portefeuille test)"


def pf_mettre_a_jour(cfg, seen):
    pc = cfg.get('portefeuille_fictif', {})
    if not pc.get('actif'):
        return
    pf = pf_load(cfg)
    duree = pc.get('duree_heures', 72) * 3600
    for key, p in list(pf['ouvertes'].items()):
        try:
            pair = best_pair(p['chain'], p['addr'])
        except Exception:
            continue
        prix = fnum(pair.get('priceUsd')) if pair else 0
        liq = fnum((pair.get('liquidity') or {}).get('usd')) if pair else 0
        valeur = p['mise'] * (prix / p['prix0']) if (p['prix0'] and liq >= 1000) else 0.0
        p['valeur'] = valeur
        fin = time.time() - p['t0'] >= duree
        stop = valeur <= p['mise'] * (1 - pc.get('stop_perte_pct', 100) / 100)
        prise = valeur >= p['mise'] * (1 + pc.get('prise_benefice_pct', 10 ** 6) / 100)
        if fin or stop or prise or valeur == 0:
            pf['cash'] += valeur
            pf['fermees'] += 1
            pf['ouvertes'].pop(key)
            raison = 'fin de période' if fin else ('stop' if stop else ('objectif' if prise else 'liquidité retirée'))
            write_csv(JOURNAL_PF, ['date', 'action', 'nom', 'mise_eur', 'valeur_eur', 'resultat_%', 'cash_eur'],
                      [f"{datetime.now():%Y-%m-%d %H:%M}", f"VENTE ({raison})", p['nom'], f"{p['mise']:.2f}", f"{valeur:.2f}",
                       f"{(valeur / p['mise'] - 1) * 100:.0f}", f"{pf['cash']:.2f}"])
    save(PORTEF, pf)
    cle = f"pfh:{datetime.now():%Y-%m-%d %H}"
    if cle not in seen:
        seen[cle] = time.time()
        total = pf['cash'] + sum(p['valeur'] for p in pf['ouvertes'].values())
        write_csv(ROOT / 'historique_portefeuille.csv', ['date', 'valeur_eur', 'mises_en_cours'],
                  [f"{datetime.now():%Y-%m-%d %H:%M}", f"{total:.2f}", len(pf['ouvertes'])])


def pf_resume(cfg):
    if not cfg.get('portefeuille_fictif', {}).get('actif'):
        return []
    pf = pf_load(cfg)
    total = pf['cash'] + sum(p['valeur'] for p in pf['ouvertes'].values())
    return [f"💶 Portefeuille fictif (depuis le {pf['debut']}) : {total:.2f} € pour {pf['depart']:.0f} € au départ "
            f"({(total / pf['depart'] - 1) * 100:+.0f} %) · {len(pf['ouvertes'])} mises en cours · {pf['fermees']} terminées"]


# ---------- 3. mes cryptos ----------
def scan_mes_cryptos(cfg, seen):
    ids = [i.strip() for i in cfg.get('mes_cryptos', []) if i.strip()]
    if not ids:
        return
    url = ('https://api.coingecko.com/api/v3/coins/markets?vs_currency=eur&price_change_percentage=1h,24h&ids='
           + urllib.parse.quote(','.join(ids)))
    try:
        coins = get_json(url)
    except Exception as e:
        log(f"CoinGecko (mes cryptos) indisponible : {e}"); return
    s1, s24 = cfg['seuil_alerte_1h_pct'], cfg['seuil_alerte_24h_pct']
    noms = {}
    for c in coins:
        nom = f"{c.get('name')} ({str(c.get('symbol', '')).upper()})"
        noms[c['id']] = (c.get('name', ''), str(c.get('symbol', '')))
        prix = fnum(c.get('current_price'))
        v1 = fnum(c.get('price_change_percentage_1h_in_currency'))
        v24 = fnum(c.get('price_change_percentage_24h_in_currency') or c.get('price_change_percentage_24h'))
        cle = f"mouv:{c['id']}"
        if (abs(v1) >= s1 or abs(v24) >= s24) and time.time() - seen.get(cle, 0) > 6 * 3600:
            seen[cle] = time.time()
            sens = '🚀' if (v1 if abs(v1) >= s1 else v24) > 0 else '🔻'
            notify(cfg, f"{sens} {nom} : {v1:+.1f} % en 1 h, {v24:+.1f} % en 24 h",
                   f"Prix : {prix:,.4g} €".replace(',', ' '), 4, ['moneybag'],
                   f"https://www.coingecko.com/fr/pieces/{c['id']}")
            journal('MES CRYPTOS', nom, '', f"1 h {v1:+.1f} % · 24 h {v24:+.1f} % · {prix:.6g} €", '')
    cle = f"mch:{datetime.now():%Y-%m-%d %H}"
    if cle not in seen:
        seen[cle] = time.time()
        for c in coins:
            write_csv(ROOT / 'historique_mes_cryptos.csv', ['date', 'id', 'nom', 'prix_eur', 'var_24h_pct'],
                      [f"{datetime.now():%Y-%m-%d %H:%M}", c['id'], c.get('name'), c.get('current_price'),
                       f"{fnum(c.get('price_change_percentage_24h_in_currency') or c.get('price_change_percentage_24h')):.2f}"])
    seen['_noms_mes_cryptos'] = {k: list(v) for k, v in noms.items()}
    seen['_noms_mes_cryptos_t'] = time.time()


# ---------- 4. actus et tendances ----------
EXCHANGES = r"(binance|coinbase|kraken|upbit|bybit|okx|bitget|robinhood|bithumb)"
RE_LISTING = re.compile(rf"\b{EXCHANGES}\b.*\b(will list|to list|lists|listing|launchpool|adds?|delist\w*)\b|\b(will list|lists|listing|delist\w*)\b.*\b{EXCHANGES}\b", re.I)
RE_SECU = re.compile(r"\b(hack(ed|ers?)?|exploit(ed)?|drained|stolen|rug ?pull|breach)\b", re.I)
RE_REGLE = re.compile(r"\b(ETF|SEC|CFTC|MiCA)\b.*\b(approv\w*|reject\w*|sues?|charges?|launch\w*|ban\w*)\b|\b(approv\w*|reject\w*)\b.*\bETF\b", re.I)
RE_CRYPTO = re.compile(r"\b(crypto|bitcoin|btc|ether|eth|solana|token|coin|stablecoin|defi|blockchain|exchange|wallet)\b", re.I)


def traduire(cfg, seen, texte):
    """Traduit en français (MyMemory, gratuit). Garde le texte d'origine si le service ne répond pas."""
    if not cfg.get('traduction_auto') or not texte:
        return texte
    cle = '_tr:' + texte[:200]
    if cle in seen:
        return seen[cle]
    try:
        q = urllib.parse.urlencode({'q': texte[:450], 'langpair': 'en|fr', **({'de': cfg['email_traduction']} if cfg.get('email_traduction') else {})})
        fr = (get_json('https://api.mymemory.translated.net/get?' + q).get('responseData') or {}).get('translatedText') or ''
        if fr and 'MYMEMORY WARNING' not in fr.upper() and 'QUERY LENGTH' not in fr.upper():
            seen[cle] = fr
            return fr
    except Exception:
        pass
    return texte


def scan_actus(cfg, seen):
    mes = seen.get('_noms_mes_cryptos', {})
    termes = [n for v in mes.values() for n in v if len(n) >= 3]
    re_mes = re.compile(r"\b(" + '|'.join(re.escape(t) for t in termes) + r")\b", re.I) if termes else None
    for url in cfg['flux_actus']:
        if time.time() < max(PAUSE_FLUX.get(url, 0), seen.get('_pause:' + url, 0)):
            continue
        try:
            root = ET.fromstring(get_text(url))
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                PAUSE_FLUX[url] = seen['_pause:' + url] = time.time() + 6 * 3600
            log(f"Flux indisponible ({url}) : {e}"); continue
        except Exception as e:
            log(f"Flux indisponible ({url}) : {e}"); continue
        for item in root.iter('item'):
            titre = (item.findtext('title') or '').strip()
            lien = (item.findtext('link') or '').strip()
            key = 'news:' + (lien or titre)
            if not titre or key in seen:
                continue
            seen[key] = time.time()
            motif = None
            if RE_LISTING.search(titre):
                motif = '📈 Listing'
            elif RE_SECU.search(titre) and RE_CRYPTO.search(titre):
                motif = '🚨 Sécurité'
            elif RE_REGLE.search(titre):
                motif = '⚖️ Régulation'
            m = re_mes.search(titre) if re_mes else None
            if m:
                motif = f"⭐ {m.group(0)}" + (f" · {motif}" if motif else '')
            titre_fr = traduire(cfg, seen, titre) if motif else titre
            journal('ACTU', titre_fr[:120], motif or '', url, lien)
            if motif:
                notify(cfg, f"{motif} — actu crypto", titre_fr + (f"\n({titre})" if titre_fr != titre else ''),
                       4 if m else 3, ['newspaper'], lien)


def scan_tendances(cfg, seen):
    try:
        coins = get_json('https://api.coingecko.com/api/v3/search/trending').get('coins') or []
    except Exception as e:
        log(f"CoinGecko indisponible : {e}"); return
    for c in coins[:10]:
        it = c.get('item') or {}
        key = f"trend:{it.get('id')}:{datetime.now():%Y-%m-%d}"
        if key in seen:
            continue
        seen[key] = time.time()
        journal('TENDANCE', f"{it.get('name')} ({it.get('symbol')})", '', f"rang capitalisation : {it.get('market_cap_rank')}",
                f"https://www.coingecko.com/fr/pieces/{it.get('id')}")


# ---------- 5. résumé du matin et bilan du dimanche ----------
def lignes_depuis(heures):
    depuis = datetime.now() - timedelta(hours=heures)
    out = []
    for r in read_csv(JOURNAL):
        try:
            if datetime.strptime(r['date'], '%Y-%m-%d %H:%M') >= depuis:
                out.append(r)
        except Exception:
            pass
    return out


def resume_du_jour(cfg, seen):
    key = f"resume:{datetime.now():%Y-%m-%d}"
    if key in seen or datetime.now().hour < cfg['heure_resume']:
        return
    seen[key] = time.time()
    L = lignes_depuis(24)
    toks = sorted([r for r in L if r['type'] == 'NOUVEAU TOKEN'], key=lambda r: -fnum(r['note']))[:5]
    tend = [r['nom'] for r in L if r['type'] == 'TENDANCE'][:7]
    arn = sum(1 for r in L if r['type'] == 'ARNAQUE')
    fortes = [r['nom'] for r in L if r['type'] == 'ACTU' and r['note']][:5]
    msg = ['Meilleurs nouveaux tokens :'] + ([f"• {r['nom']} {r['note']}/10" for r in toks] or ['• aucun'])
    msg += ['', 'Tendances : ' + (', '.join(tend) or '—'), f"Arnaques écartées : {arn}", '', 'Actus fortes :']
    msg += ([f"• {t}" for t in fortes] or ['• aucune'])
    st = stats_par_note(7)
    if st:
        msg += ['', 'Fiabilité des notes (7 jours) :'] + st
    msg += [''] + pf_resume(cfg) if pf_resume(cfg) else []
    notify(cfg, f"☀️ Résumé crypto du {datetime.now():%d/%m}", '\n'.join(msg), 3, ['sunny'])


def bilan_semaine(cfg, seen):
    now = datetime.now()
    key = f"bilan:{now:%Y-%W}"
    if now.weekday() != 6 or now.hour < cfg['heure_resume'] or key in seen:
        return
    seen[key] = time.time()
    L = lignes_depuis(7 * 24)
    nb_tok = sum(1 for r in L if r['type'] == 'NOUVEAU TOKEN')
    nb_alerte = sum(1 for r in L if r['type'] == 'NOUVEAU TOKEN' and fnum(r['note']) >= cfg['note_min_alerte'])
    arn = sum(1 for r in L if r['type'] == 'ARNAQUE')
    S = [r for r in read_csv(JOURNAL_SUIVI) if r['apres'] == '72 h']
    try:
        S = [r for r in S if datetime.strptime(r['date'], '%Y-%m-%d %H:%M') >= now - timedelta(days=7)]
    except Exception:
        pass
    top = sorted(S, key=lambda r: -fnum(r['variation_%']))[:3]
    flop = sorted(S, key=lambda r: fnum(r['variation_%']))[:3]
    rugs = sum(1 for r in S if 'rug' in r['verdict'] or r['verdict'] == 'disparu')
    msg = [f"Tokens analysés : {nb_tok} (dont {nb_alerte} signalés) · arnaques écartées : {arn}",
           '', 'Meilleurs à 72 h :'] + ([f"• {r['nom']} ({r['note']}/10) : {fnum(r['variation_%']):+.0f} %" for r in top] or ['• —'])
    msg += ['', 'Pires à 72 h :'] + ([f"• {r['nom']} ({r['note']}/10) : {fnum(r['variation_%']):+.0f} %" for r in flop] or ['• —'])
    msg += ['', f"Liquidité retirée / disparus : {rugs}", '', 'Fiabilité des notes :'] + (stats_par_note(7) or ['• pas encore assez de recul'])
    msg += [''] + pf_resume(cfg) if pf_resume(cfg) else []
    notify(cfg, f"📊 Bilan crypto de la semaine ({now:%d/%m})", '\n'.join(msg), 3, ['bar_chart'])


# ---------- boucle ----------
def un_tour(cfg):
    seen = load(STATE, {})
    for fn in (scan_mes_cryptos, scan_nouveaux_tokens, suivre_signaux, pf_mettre_a_jour, scan_tendances, scan_actus,
               resume_du_jour, bilan_semaine):
        try:
            fn(cfg, seen)
        except Exception as e:
            log(f"{fn.__name__} ERREUR : {e}")
    (ROOT / 'derniere_maj.txt').write_text(f"{datetime.now():%d/%m/%Y %H:%M}", encoding='utf-8')
    trs = [k for k in seen if k.startswith('_tr:')]
    for k in trs[:-500]:
        seen.pop(k, None)
    limite = time.time() - 7 * 86400
    save(STATE, {k: v for k, v in seen.items() if k.startswith('_') or not isinstance(v, (int, float)) or v >= limite})


def premier_lancement(cfg):
    """Crée un canal ntfy personnel si config.json n'en a pas (pratique pour offrir l'outil)."""
    if not cfg.get('ntfy_topic'):
        cfg['ntfy_topic'] = 'veille-' + secrets.token_hex(6)
        CONFIG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding='utf-8')
        msg = (f"\n=== PREMIER LANCEMENT ===\nTon canal personnel : {cfg['ntfy_topic']}\n"
               "Sur ton téléphone : installe l'appli « ntfy », bouton +, abonne-toi à ce nom exact.\n"
               "Puis lance TEST_NOTIFICATION.bat.\n")
        print(msg)
        (ROOT / 'MON_CANAL_NTFY.txt').write_text(msg, encoding='utf-8')
    return cfg


def main():
    cfg = load(CONFIG, None)
    if not cfg:
        print('config.json introuvable ou illisible'); return
    if os.environ.get('NTFY_TOPIC'):
        cfg['ntfy_topic'] = os.environ['NTFY_TOPIC'].strip()   # secret GitHub (mode cloud)
    else:
        cfg = premier_lancement(cfg)
    if '--test' in sys.argv:
        notify(cfg, '✅ Test veille crypto', 'Si tu lis ceci sur ton téléphone, les alertes fonctionnent.', 4, ['white_check_mark'])
        log('Notification de test envoyée'); return
    if '--once' in sys.argv:
        if load(STATE, None) is None:   # tout premier passage : on mémorise l'existant sans alerter ni miser
            un_tour(dict(cfg, mode_essai_sans_envoi=True, pas_de_mise=True))
            log("Premier passage fait en silence (mémorisation de l'existant).")
        else:
            un_tour(cfg)
        return
    log('=== Veille crypto démarrée (Ctrl+C pour arrêter) ===')
    if load(STATE, None) is None:
        un_tour(dict(cfg, mode_essai_sans_envoi=True, pas_de_mise=True))
        log("Premier passage fait en silence (mémorisation de l'existant).")
        time.sleep(max(5, cfg['intervalle_minutes']) * 60)
    while True:
        un_tour(cfg)
        time.sleep(max(5, cfg['intervalle_minutes']) * 60)


if __name__ == '__main__':
    main()
