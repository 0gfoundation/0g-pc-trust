// What /check/ looks up, published as it is built into the page: the certificates
// archived from gateway machines with pcverify's verdicts, and what is on file for
// each environment. The pc-trust-check skill (skills/pc-trust-check) reads it and
// runs the page's own lookup (lib/check) over it, so both give the same answer.
import { checkData } from '@/lib/reports'

export const dynamic = 'force-static'

export function GET() {
  return Response.json(checkData())
}
