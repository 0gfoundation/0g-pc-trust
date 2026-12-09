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
  attested: { label: '核对通过', tone: 'ok' },
  attestation_incomplete: { label: '未能完成核对', tone: 'warn' },
  attestation_failed: { label: '未通过', tone: 'bad' },
  no_record: { label: '没有证明材料', tone: 'bad' },
}

export const STEP_OUTCOME: Record<StepOutcome, { label: string; tone: Tone }> = {
  pass: { label: '通过', tone: 'ok' },
  fail: { label: '未通过', tone: 'bad' },
  incomplete: { label: '未完成', tone: 'warn' },
  skipped: { label: '不需要', tone: '' },
  '': { label: '未进行', tone: '' },
}

/** The seven steps of GATEWAY-EVIDENCE.md §6.2, in plain words. */
export const STEPS: { step: string; title: string; what: string; failed: string; incomplete: string }[] = [
  {
    step: 'V1',
    title: '存档对得上',
    what: '存档目录名就是证书和硬件报告本身的 SHA-256，材料没有被挪用。',
    failed: '存档里的材料和这张证书对不上',
    incomplete: '存档里的材料不全',
  },
  {
    step: 'V2',
    title: '材料完整',
    what: '证明材料逐个文件按清单（sha256sum.txt）校验，证书写的是这个域名。',
    failed: '证明材料被改动过，或证书不是这个域名的',
    incomplete: '证明材料不全',
  },
  {
    step: 'V3',
    title: '硬件签名',
    what: '硬件报告（TDX quote）由 Intel 签名，用存档时的 Intel 证书链和吊销信息核验；时间由 Sigstore 公共时间戳确定。',
    failed: '硬件报告的 Intel 签名核验不通过',
    incomplete: '硬件报告无法核验（缺少 Intel 证书链或时间戳）',
  },
  {
    step: 'V4',
    title: '绑定证书',
    what: '硬件报告里的 report_data 等于材料清单的哈希，因此这张证书出自这台机器。',
    failed: '硬件报告没有绑定这张证书',
    incomplete: '无法确认硬件报告绑定了这张证书',
  },
  {
    step: 'V5',
    title: '启动日志',
    what: '启动日志逐条重放，结果等于硬件报告里的 RTMR3，日志没有被改写。',
    failed: '启动日志与硬件报告不符',
    incomplete: '缺少启动日志',
  },
  {
    step: 'V6',
    title: '代码版本已批准',
    what: '机器启动的代码（app-compose 的哈希）在证书签发时已经公示并生效。',
    failed: '运行的代码版本在证书签发时没有被批准',
    incomplete: '无法确认代码版本是否被批准',
  },
  {
    step: 'V7',
    title: '系统镜像已批准',
    what: '机器的系统镜像（MRTD、RTMR1、RTMR2）是公示过的镜像。',
    failed: '系统镜像没有被批准',
    incomplete: '无法确认系统镜像是否被批准',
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
  if (!a) return '过渡期规则：该环境尚未部署公示合约，与 0g-pc-e2ee 已发布的版本（及内置的系统镜像清单）比对'
  const where = a.contract ? `${a.env} 公示合约 ${short(a.contract, 6)}…` : `${a.env} 公示合约`
  const back = a.backfilled ? '（证书签发早于合约部署，按补录的记录判断）' : ''
  if (a.outcome === 'unknown') return `${where}：读取失败，无法判断`
  if (a.outcome === 'rejected' && !label) return `${where}：没有批准这个版本${back}`
  const verdict = a.outcome === 'approved' ? '已批准' : '未批准'
  return `${where}中的记录「${label || short(a.record_id)}」：${verdict}${back}`
}

/** One sentence that says what a certificate's result means. */
export function headline(c: CertReport, labels: Labels): string {
  const r = primaryRecord(c)
  switch (c.status) {
    case 'attested': {
      const code = codeLabel(r, labels)
      const os = osLabel(r, labels)
      return `这张证书的私钥在 Intel TDX 可信执行环境中生成；那台机器运行的是已公示的代码版本 ${code || '（未命名）'}${os ? `，系统镜像 ${os}` : ''}。`
    }
    case 'no_record':
      return '存档里没有这张证书的证明材料，无法说明它来自可信执行环境。'
    case 'attestation_failed':
    case 'attestation_incomplete': {
      const want = c.status === 'attestation_failed' ? 'fail' : 'incomplete'
      const i = r ? r.steps.findIndex((s) => s.outcome === want) : -1
      const why = i >= 0 ? STEPS[i]![want === 'fail' ? 'failed' : 'incomplete'] : ''
      return c.status === 'attestation_failed'
        ? `核对没有通过${why ? `：${why}` : ''}。`
        : `核对没有完成${why ? `：${why}` : ''}，但没有发现不符。`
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
