// What `pcverify cert -json` reports (client/certcheck.Document in 0g-pc-e2ee), and how
// this site says it in plain words. Pure: runs at build time and in the browser alike.

export type CertStatus = 'attested' | 'attestation_incomplete' | 'attestation_failed' | 'no_record'
export type StepOutcome = 'pass' | 'fail' | 'incomplete' | 'skipped' | ''

export interface Approval {
  source: string
  outcome: 'approved' | 'rejected' | 'unknown'
  detail: string
  env: string
  chain_id: number
  contract?: string
  block?: number
  record_id: string
  backfilled?: boolean
}

export interface Step {
  step: string
  title: string
  outcome: StepOutcome
  detail: string
}

export interface RecordReport {
  quote_sha256: string
  outcome: 'pass' | 'fail' | 'incomplete'
  steps: Step[]
  not_before?: string
  not_after?: string
  issued?: string
  timestamp?: string
  timestamp_file?: string
  timestamp_signer?: string
  dcap_time?: string
  capture?: string
  current?: string
  mr_config_version?: number
  compose_hash?: string
  release?: string
  os_image?: string
  rtmr0?: string
  app_id?: string
  instance_id?: string
  compose_approval?: Approval
  os_image_approval?: Approval
}

export interface CertReport {
  domain: string
  cert_sha256: string
  status: CertStatus
  records: RecordReport[]
}

export interface ReportDocument {
  pcverify: { version: string; revision?: string; modified?: boolean; go: string }
  domain: string
  environment?: string
  generated_at: string
  online: boolean
  status: CertStatus
  certificates: CertReport[]
}

export type Tone = 'ok' | 'warn' | 'bad' | ''

export const STATUS: Record<CertStatus, { label: string; tone: Tone }> = {
  attested: { label: 'Verified', tone: 'ok' },
  attestation_incomplete: { label: 'Incomplete', tone: 'warn' },
  attestation_failed: { label: 'Failed', tone: 'bad' },
  no_record: { label: 'No evidence', tone: 'bad' },
}

export const STEP_OUTCOME: Record<StepOutcome, { label: string; tone: Tone }> = {
  pass: { label: 'pass', tone: 'ok' },
  fail: { label: 'fail', tone: 'bad' },
  incomplete: { label: 'incomplete', tone: 'warn' },
  skipped: { label: 'not needed', tone: '' },
  '': { label: 'not run', tone: '' },
}

/** The seven steps of GATEWAY-EVIDENCE.md §6.2, in plain words. */
export const STEPS: { step: string; title: string; what: string; failed: string; incomplete: string }[] = [
  {
    step: 'V1',
    title: 'Filed under its own name',
    what: 'The archive directories are named by the SHA-256 of the certificate and of the hardware report, so nothing was filed under another certificate.',
    failed: 'the archived evidence does not belong to this certificate',
    incomplete: 'the archived evidence is incomplete',
  },
  {
    step: 'V2',
    title: 'Evidence intact',
    what: 'Every file of the evidence matches its manifest (sha256sum.txt), and the certificate names this domain.',
    failed: 'the evidence was altered, or the certificate is not for this domain',
    incomplete: 'the evidence is incomplete',
  },
  {
    step: 'V3',
    title: 'Signed by Intel',
    what: "The hardware report (TDX quote) carries Intel's signature, checked against the certificate chain and revocation lists archived with it, at a time fixed by a public Sigstore timestamp.",
    failed: "Intel's signature on the hardware report does not verify",
    incomplete: "the hardware report could not be checked (Intel's collateral or a timestamp is missing)",
  },
  {
    step: 'V4',
    title: 'Bound to the certificate',
    what: "The report's report_data is the hash of the evidence manifest, so this certificate came from this machine.",
    failed: 'the hardware report does not bind this certificate',
    incomplete: 'whether the hardware report binds this certificate could not be checked',
  },
  {
    step: 'V5',
    title: 'Boot log replays',
    what: "Each boot event was folded into RTMR3, a register that only code inside the TD can extend — the host and the operator cannot. Replaying the log reproduces the report's RTMR3, so every entry was recorded by the machine's own boot code, unaltered.",
    failed: 'the boot log does not match the hardware report',
    incomplete: 'the boot log is missing',
  },
  {
    step: 'V6',
    title: 'Code version approved',
    what: 'The code the machine booted (the hash of its app-compose) was published and in force when the certificate was issued.',
    failed: 'the code version it ran was not approved when the certificate was issued',
    incomplete: 'whether the code version was approved could not be determined',
  },
  {
    step: 'V7',
    title: 'OS image approved',
    what: "The machine's OS image (MRTD, RTMR1, RTMR2) is a published one.",
    failed: 'the OS image is not approved',
    incomplete: 'whether the OS image was approved could not be determined',
  },
]

export const short = (h: string, n = 8) => (h.startsWith('0x') ? h.slice(0, n + 2) : h.slice(0, n))

/** "2026-12-03 09:52 UTC", or '' for an empty input. */
export function fmtUTC(iso?: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`
}

/** The record a certificate's status rests on: pcverify lists passing records first. */
export function primaryRecord(c: CertReport): RecordReport | null {
  return c.records[0] ?? null
}

/** Record id (0x-less, lowercase) → the version label records.json gives it. */
export type Labels = Record<string, string>

const bare = (h: string) => h.toLowerCase().replace(/^0x/, '')

/** The version records.json gives an approval's record, or ''. */
export function labelOf(a: Approval | undefined, labels: Labels): string {
  return a ? (labels[bare(a.record_id)] ?? '') : ''
}

/** The code version a record ran: the release it matched, or the registry record's version. */
export function codeLabel(r: RecordReport | null, labels: Labels): string {
  if (!r) return ''
  if (r.release) return r.release
  const a = r.compose_approval
  const l = a ? labels[bare(a.record_id)] : undefined
  if (l) return l
  return r.compose_hash ? `compose ${short(r.compose_hash)}` : ''
}

export function osLabel(r: RecordReport | null, labels: Labels): string {
  if (!r) return ''
  const a = r.os_image_approval
  const l = a ? labels[bare(a.record_id)] : undefined
  if (l) return l
  return r.os_image ?? ''
}

/** Where an approval came from, in a sentence. */
export function approvalBasis(a: Approval | undefined, label: string): string {
  if (!a)
    return 'Interim rule: no registry contract is deployed for this environment yet, so it is compared with the published releases of 0g-pc-e2ee (and the OS images pcverify lists)'
  const where = a.contract ? `the ${a.env} registry ${short(a.contract, 6)}…` : `the ${a.env} registry`
  const back = a.backfilled ? ' (the certificate predates the contract, so it is judged by backfilled records)' : ''
  if (a.outcome === 'unknown') return `${cap(where)} could not be read`
  if (a.outcome === 'rejected' && !label) return `Not approved in ${where}${back}`
  const verdict = a.outcome === 'approved' ? 'Approved' : 'Not approved'
  return `${verdict} in ${where}, record “${label || short(a.record_id)}”${back}`
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

/** One sentence that says what a certificate's result means. */
export function headline(c: CertReport, labels: Labels): string {
  const r = primaryRecord(c)
  switch (c.status) {
    case 'attested': {
      const code = codeLabel(r, labels)
      const os = osLabel(r, labels)
      return `This certificate's key was generated inside an Intel TDX trusted execution environment, on a machine running the published code version ${code || '(unnamed)'}${os ? ` on the OS image ${os}` : ''}.`
    }
    case 'no_record':
      return 'The archive holds no evidence for this certificate, so nothing shows it came from a trusted execution environment.'
    case 'attestation_failed':
    case 'attestation_incomplete': {
      const want = c.status === 'attestation_failed' ? 'fail' : 'incomplete'
      const i = r ? r.steps.findIndex((s) => s.outcome === want) : -1
      const why = i >= 0 ? STEPS[i]![want === 'fail' ? 'failed' : 'incomplete'] : ''
      return c.status === 'attestation_failed'
        ? `The check failed${why ? `: ${why}` : ''}.`
        : `The check is incomplete${why ? `: ${why}` : ''}. Nothing was found that contradicts it.`
    }
  }
}

/** A SHA-256 fingerprint as people copy it (colons, spaces, either case) → 64 hex, or null. */
export function normalizeFingerprint(s: string): string | null {
  const h = s.trim().replace(/^sha-?256\s*(fingerprint)?\s*[:=]?\s*/i, '').replace(/[\s:]/g, '').toLowerCase()
  return /^[0-9a-f]{64}$/.test(h) ? h : null
}

/** Whether t falls in a certificate's validity: before, during or after. */
export function validityAt(r: RecordReport | null, t: Date): 'before' | 'valid' | 'after' | 'unknown' {
  if (!r?.not_before || !r.not_after) return 'unknown'
  if (t < new Date(r.not_before)) return 'before'
  if (t > new Date(r.not_after)) return 'after'
  return 'valid'
}

/** The worst of some statuses, in pcverify's order: failed or unrecorded, then incomplete. */
export function worstStatus(s: CertStatus[]): CertStatus {
  const rank: Record<CertStatus, number> = { attested: 0, attestation_incomplete: 1, attestation_failed: 2, no_record: 2 }
  return s.reduce<CertStatus>((w, x) => (rank[x] > rank[w] ? x : w), 'attested')
}

/** The trust chain as a picture shows it: five links, each one or two of the seven steps. */
/**
 * What the five links check, in one sentence. "Check", not "show": it sits above the
 * newest certificate's chain whatever that certificate's result is.
 */
export const CHAIN_CLAIM =
  'The five links check that this certificate’s key was created inside a genuine Intel TDX machine, running approved code on an approved OS image.'

/**
 * The five links of the trust chain. `plain` says what a link establishes, for a reader
 * who does not know the registers in `kicker`; `steps` are the spec's step ids, shown
 * only where steps are listed one by one (they match pcverify's output).
 */
export const CHAIN: { key: string; kicker: string; title: string; plain: string; steps: string[] }[] = [
  { key: 'cert', kicker: 'TLS · archived', title: 'Certificate', plain: 'The evidence on file is this certificate’s, unaltered.', steps: ['V1', 'V2'] },
  { key: 'intel', kicker: 'TDX quote', title: 'Signed by Intel', plain: 'A genuine Intel TDX machine vouches for this certificate.', steps: ['V3', 'V4'] },
  { key: 'boot', kicker: 'RTMR3 replay', title: 'Boot log', plain: 'Only code inside the machine can write this log — not the host, not the operator. It names the app it booted.', steps: ['V5'] },
  { key: 'code', kicker: 'App-compose', title: 'Code version', plain: 'The code it ran was approved when the certificate was issued.', steps: ['V6'] },
  { key: 'os', kicker: 'MRTD · RTMR1-2', title: 'OS image', plain: 'Its operating system is an approved image.', steps: ['V7'] },
]

const STEP_RANK: Record<StepOutcome, number> = { pass: 0, skipped: 0, '': 1, incomplete: 2, fail: 3 }

/** One link's outcome: the worst of its steps; a link with no steps run is ''. */
export function linkOutcome(r: RecordReport | null, steps: string[]): StepOutcome {
  if (!r) return ''
  const got = r.steps.filter((s) => steps.includes(s.step))
  if (got.length === 0) return ''
  return got.reduce<StepOutcome>((w, s) => (STEP_RANK[s.outcome] > STEP_RANK[w] ? s.outcome : w), got[0]!.outcome)
}

/** Why a link did not pass, in the words of its first failing step, or ''. */
export function linkReason(r: RecordReport | null, steps: string[]): string {
  if (!r) return ''
  for (const s of r.steps) {
    if (!steps.includes(s.step)) continue
    const plain = STEPS.find((p) => p.step === s.step)
    if (s.outcome === 'fail') return plain?.failed ?? s.detail
    if (s.outcome === 'incomplete') return plain?.incomplete ?? s.detail
  }
  return ''
}
