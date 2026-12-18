// DAO pilot browser client. No dependencies, no external scripts.
// The holder key is generated non-extractable in WebCrypto and lives only in
// this tab; the credential is kept in memory only.
'use strict'

const $ = id => document.getElementById(id)
const enc = new TextEncoder()
const b64u = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const b64uJson = obj => b64u(enc.encode(JSON.stringify(obj)))
const sha256 = async text => b64u(await crypto.subtle.digest('SHA-256', enc.encode(text)))
const say = (el, text, cls = '') => { el.textContent = text; el.className = 'status ' + cls }

let holderKeys, publicJwk, credential, config

async function api(path, body) {
  const res = await fetch(path, {
    method: 'POST', credentials: 'same-origin',
    headers: { 'content-type': 'application/json' }, body: JSON.stringify(body ?? {}),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status))
  return data
}

// ES256 JWT; WebCrypto ECDSA returns raw r||s, which is exactly the JWS format.
async function signJwt(header, payload) {
  const input = b64uJson(header) + '.' + b64uJson(payload)
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, holderKeys.privateKey, enc.encode(input))
  return input + '.' + b64u(sig)
}

async function init() {
  config = await (await fetch('/api/config')).json()
  const mode = $('mode')
  if (config.dataMode === 'demo') {
    mode.className = 'banner demo'
    mode.textContent = 'DEMO-DATA: lånehistoriken är påhittad för att visa flödet. Den säger ingenting om din riktiga plånbok.'
    $('scenarioRow').hidden = false
  } else {
    mode.className = 'banner mainnet'
    mode.textContent = 'Riktig Ethereum-data (Aave V3). Första kontrollen kan ta lång tid.'
  }
  const p = config.policy
  $('rule').textContent = `Regel: du ska ha lånat och själv betalat tillbaka ett lån på Aave (minst 7 dagar) före ${p.repaidBorrowBefore.slice(0, 10)}, och inte ha blivit likviderad.`
}

$('connect').onclick = async () => {
  const s = $('s1')
  try {
    if (!window.ethereum) return say(s, 'Ingen wallet hittades. Installera t.ex. MetaMask i webbläsaren.', 'bad')
    const [address] = await window.ethereum.request({ method: 'eth_requestAccounts' })
    say(s, 'Signera meddelandet i din wallet…', 'wait')
    const { message } = await api('/api/issuer/ownership-challenge', { address })
    const hex = '0x' + Array.from(enc.encode(message), b => b.toString(16).padStart(2, '0')).join('')
    const signature = await window.ethereum.request({ method: 'personal_sign', params: [hex, address] })
    const r = await api('/api/issuer/ownership-verify', { message, signature })
    say(s, 'Klart: ägarskapet bevisat för ' + r.address.slice(0, 6) + '…' + r.address.slice(-4), 'good')
    $('issue').disabled = false
  } catch (e) { say(s, 'Misslyckades: ' + e.message, 'bad') }
}

$('issue').onclick = async () => {
  const s = $('s2')
  try {
    say(s, 'Skapar din intygsnyckel och hämtar intyget…', 'wait')
    holderKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
    const full = await crypto.subtle.exportKey('jwk', holderKeys.publicKey)
    publicJwk = { kty: full.kty, crv: full.crv, x: full.x, y: full.y }
    const req = await api('/api/issuer/issuance-request', config.dataMode === 'demo' ? { demoScenario: $('scenario').value } : {})
    const iat = Math.floor(Date.now() / 1000)
    const proofJwt = await signJwt(
      { alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: publicJwk },
      { nonce: req.nonce, aud: req.audience, iat, exp: iat + 120 },
    )
    const r = await api('/api/issuer/credential', { proofJwt })
    if (r.status !== 'issued') { credential = undefined; $('enter').disabled = true; return say(s, 'Inget intyg: ingen av kontrollerna gav ett ja.', 'bad') }
    credential = r.credential
    const names = { repaidBorrow: 'har lånat och betalat tillbaka', noKnownLiquidation: 'ingen känd likvidation' }
    say(s, 'Intyget innehåller: ' + r.claims.map(c => names[c]).join(' + '), 'good')
    $('enter').disabled = false
  } catch (e) { say(s, 'Misslyckades: ' + e.message, 'bad') }
}

$('enter').onclick = async () => {
  const s = $('s3')
  try {
    const ch = await api('/api/dao/challenge')
    const disclose = ['repaidBorrow', 'noKnownLiquidation'].filter(n => credential.disclosures[n])
    const sdJwt = [credential.issuerSignedJwt, ...disclose.map(n => credential.disclosures[n])].join('~') + '~'
    const iat = Math.floor(Date.now() / 1000)
    const kb = await signJwt({ alg: 'ES256', typ: 'kb+jwt' }, { nonce: ch.nonce, aud: ch.audience, iat, exp: iat + 120, sd_hash: await sha256(sdJwt) })
    const r = await api('/api/dao/enter', { presentation: sdJwt + kb })
    if (r.access === 'granted') say(s, 'Välkommen in! DAO:n fick bara veta att villkoret är uppfyllt – inte din adress eller dina transaktioner.', 'good')
    else {
      const why = { missing_required_disclosure: 'intyget saknar ett av villkoren', policy_not_met: 'villkoret är inte uppfyllt', credential_revoked: 'intyget är återkallat' }
      say(s, 'Nekad: ' + (why[r.reason] || r.reason), 'bad')
    }
  } catch (e) { say(s, 'Misslyckades: ' + e.message, 'bad') }
}

init().catch(() => say($('mode'), 'Kunde inte ladda piloten.', 'bad'))
