// The pc-trust-check skill (skills/pc-trust-check) as a ZIP, built with the site from
// the same commit, so the download is always the skill for this build's
// /check/data.json. /check/ links it.
import { skillZip } from '@/lib/skillzip'

export const dynamic = 'force-static'

export function GET() {
  return new Response(skillZip('pc-trust-check'), { headers: { 'Content-Type': 'application/zip' } })
}
