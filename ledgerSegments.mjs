// agent/ledgerSegments.mjs — a room's ledger stored in SEGMENTS (v4), so an append writes one small object instead of the
// whole history (docs/ledger-segments.md; measured 2026-10-05: 4.7 GB of superseded versions for 144 MB of live ledgers,
// 42 KB written per append on average, up to 11 MB).
//
//   memory/_ledger/<room>.json            HEADER   { v:4, gen, segs }                      — the room's ledger key, as before
//   memory/_lseg_<gen>_<i>/<room>.json    SEGMENT  { v:4, i, from, boxes:[…], done? }      — `done` lives on the TAIL
//
// The boxes are byte-identical to v3's and keep their ABSOLUTE index (the AAD binds a box to it), so readers hand callers
// the same v3 shape { v:3, boxes, done } and no client ever sees v4. Keys end in `<room>.json`, so room purge, account
// erase and the bucket lifecycle cover segments unchanged.
//
// CONCURRENCY. A layout is a GENERATION (`gen`, random): converting a v3 room or rebuilding a ledger writes a whole new
// generation, then switches the header with compare-and-set — two writers never touch each other's segments, and a
// loser's generation is simply never referenced. Within a generation the TAIL is the commit point: an append is a CAS on
// the tail; opening the next segment is create-if-absent (exactly one writer wins). The header's `segs` is a HINT, bumped
// best-effort after a new segment — readers probe forward past it, so a crash between the two loses nothing.
//
// Pure apart from `io`: { read(key) → { body, etag } (absent: body null), writeIf(key, body, etag|null) → bool
// (null = create only if absent), head?(key) → etag | null, headerKey, segKey(gen, i) }.

export const SEG_BOXES = 64
export const SEG_BYTES = 256_000
export const LEDGER_V4 = 4

export const isV4Header = (p) => !!p && typeof p === 'object' && p.v === LEDGER_V4 && typeof p.gen === 'string' && Number.isInteger(p.segs) && !Array.isArray(p.boxes)
export function parseV4Header (body) {
  if (typeof body !== 'string' || body.length > 4096 || !body.includes('"gen"')) return null
  try { const p = JSON.parse(body); return isV4Header(p) ? p : null } catch { return null }
}
export const newGen = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4)
const boxBytes = (b) => String(b).length + 3

/** Split boxes into segments: at most SEG_BOXES each and SEG_BYTES each (never fewer than one box). */
export function splitBoxes (boxes) {
  const out = []; let cur = [], bytes = 0
  for (const b of boxes) {
    const n = boxBytes(b)
    if (cur.length && (cur.length >= SEG_BOXES || bytes + n > SEG_BYTES)) { out.push(cur); cur = []; bytes = 0 }
    cur.push(b); bytes += n
  }
  if (cur.length) out.push(cur)
  return out
}
const fits = (seg, add) => seg.boxes.length === 0 || (seg.boxes.length + add.length <= SEG_BOXES && seg.boxes.concat(add).reduce((s, b) => s + boxBytes(b), 0) <= SEG_BYTES)

function parseSeg (body, i) {
  let s = null; try { s = JSON.parse(body) } catch { s = null }
  if (!s || s.v !== LEDGER_V4 || s.i !== i || !Number.isInteger(s.from) || !Array.isArray(s.boxes)) throw new Error(`segment ${i} is malformed`)
  return s
}

// AT MOST io.limit SEGMENT READS AT ONCE (2026-12-09). In the enclave every read is a connection through the host's store bridge
// (infra/enclave/app/main.go serveStore dials the parent per connection), and a turn read a long room's whole history at once: the
// probe's confidential Space, 90 segments, opened 91 connections per turn — and failed 39 of 144 turns on 12-08 ("ledger unreadable
// (read_failed · TypeError: fetch failed)"), rising with the room's length while the standard tier, reading S3 directly, failed none.
// `limit` absent or 0: all at once, as before (the Lambda's S3). Results in key order.
export async function readMany (io, keys) {
  const limit = Number.isInteger(io.limit) && io.limit > 0 ? io.limit : 0
  if (!limit || keys.length <= limit) return Promise.all(keys.map((k) => io.read(k)))
  const out = new Array(keys.length)
  let next = 0
  const worker = async () => { while (next < keys.length) { const i = next++; out[i] = await io.read(keys[i]) } }
  await Promise.all(Array.from({ length: limit }, worker))
  return out
}

/** Every box, in order → { boxes, done, tail: { i, etag, seg } }. A segment missing BELOW the last one is a broken ledger
 *  and THROWS — a reader must never present a hole as a shorter room. */
export async function readAllSegments (io, header) {
  const known = Math.max(1, header.segs)
  // + the first forward probe (the header's count is a hint), asked WITH the known ones (2026-12-03, docs/TODO.md — the checkmark item:
  //   asked after them, it was one more store round trip in every read of a ledger, three per turn). It is almost always absent; a
  //   segment appended between the reads is seen by the next read — every write is a compare-and-set, so nothing rides on it.
  const reads = await readMany(io, Array.from({ length: known + 1 }, (_, i) => io.segKey(header.gen, i)))
  const segs = []
  for (let i = 0; i < known; i++) {
    if (reads[i].body == null) { if (i === 0 && header.segs === 0) break; throw new Error(`segment ${i} of ${header.segs} is missing`) }
    segs.push({ i, etag: reads[i].etag, seg: parseSeg(reads[i].body, i) })
  }
  if (segs.length === known && reads[known].body != null) { // the probe found one: probe on from there, one at a time, as before
    segs.push({ i: known, etag: reads[known].etag, seg: parseSeg(reads[known].body, known) })
    for (let i = known + 1; ; i++) {
      const r = await io.read(io.segKey(header.gen, i)); if (r.body == null) break
      segs.push({ i, etag: r.etag, seg: parseSeg(r.body, i) })
    }
  }
  const boxes = []
  for (const s of segs) { if (s.seg.from !== boxes.length) throw new Error(`segment ${s.i} starts at ${s.seg.from}, expected ${boxes.length}`); boxes.push(...s.seg.boxes) }
  const tail = segs.length ? segs[segs.length - 1] : null
  return { boxes, done: tail && Number.isInteger(tail.seg.done) ? tail.seg.done : undefined, tail }
}

/** The boxes from index `lowest` on, reading only the segments that can hold them → { boxes, base, done, tail } where boxes[0]
 *  is the box at absolute index `base` (≤ lowest). A segment holds at most SEG_BOXES boxes, so segment j starts at or before
 *  SEG_BOXES·j: segment floor(lowest / SEG_BOXES) starts at or before `lowest`, and that one to the tail are read together (2026-12-04,
 *  docs/TODO.md — the checkmark item: production's confidential polls read a big room's whole history, 86–123 store calls, to answer
 *  a reader who already held all but the newest few). Anything unexpected → the whole ledger, as readAllSegments reads it. */
export async function readSegmentsFrom (io, header, lowest) {
  const known = Math.max(1, header.segs)
  const first = Number.isInteger(lowest) && lowest > 0 ? Math.min(Math.floor(lowest / SEG_BOXES), known - 1) : 0
  const whole = async () => ({ ...await readAllSegments(io, header), base: 0 })
  if (first === 0) return whole()
  const reads = await readMany(io, Array.from({ length: known - first + 1 }, (_, k) => io.segKey(header.gen, first + k)))
  const segs = []
  for (let i = first; i < known; i++) {
    const r = reads[i - first]
    if (r.body == null) throw new Error(`segment ${i} of ${header.segs} is missing`)
    segs.push({ i, etag: r.etag, seg: parseSeg(r.body, i) })
  }
  if (reads[known - first].body != null) { // the forward probe found one: on from there, one at a time (readAllSegments)
    segs.push({ i: known, etag: reads[known - first].etag, seg: parseSeg(reads[known - first].body, known) })
    for (let i = known + 1; ; i++) {
      const r = await io.read(io.segKey(header.gen, i)); if (r.body == null) break
      segs.push({ i, etag: r.etag, seg: parseSeg(r.body, i) })
    }
  }
  const base = segs[0].seg.from
  if (!(base <= lowest)) return whole() // a segment longer than SEG_BOXES somewhere below: read it all
  const boxes = []
  for (const s of segs) { if (s.seg.from !== base + boxes.length) throw new Error(`segment ${s.i} starts at ${s.seg.from}, expected ${base + boxes.length}`); boxes.push(...s.seg.boxes) }
  const tail = segs[segs.length - 1]
  return { boxes, base, done: Number.isInteger(tail.seg.done) ? tail.seg.done : undefined, tail }
}

/** The tail alone (no history read) → { i, etag, seg } | null for an empty generation. */
export async function readTail (io, header) {
  let i = Math.max(0, header.segs - 1)
  let [r, next] = await Promise.all([io.read(io.segKey(header.gen, i)), io.read(io.segKey(header.gen, i + 1))]) // + the forward probe, together (readAllSegments)
  if (r.body == null) { if (i === 0) return null; throw new Error(`segment ${i} of ${header.segs} is missing`) }
  let cur = { i, etag: r.etag, seg: parseSeg(r.body, i) }
  for (;;) {
    r = next || await io.read(io.segKey(header.gen, cur.i + 1)); next = null; if (r.body == null) return cur
    cur = { i: cur.i + 1, etag: r.etag, seg: parseSeg(r.body, cur.i + 1) }
  }
}

/** The poll's change tag: the header's ETag + the tail's index and ETag (an append changes only the tail). */
export async function tailTag (io, headerEtag, header) {
  let i = Math.max(0, header.segs - 1)
  let [t, ahead] = await Promise.all([io.head(io.segKey(header.gen, i)), io.head(io.segKey(header.gen, i + 1))]) // + the forward probe, together (readAllSegments)
  if (t == null) return i === 0 ? `${headerEtag}.0.empty` : null
  for (;;) { const n = ahead !== undefined ? ahead : await io.head(io.segKey(header.gen, i + 1)); ahead = undefined; if (n == null) break; i++; t = n }
  return `${headerEtag}.${i}.${t}`
}
export const tagFromTail = (headerEtag, tail) => (tail ? `${headerEtag}.${tail.i}.${tail.etag}` : `${headerEtag}.0.empty`)

/** Write `boxes` as a NEW generation (create-only segments) → the header to CAS into place. */
export async function writeGeneration (io, boxes, done) {
  const gen = newGen(), parts = splitBoxes(boxes)
  let from = 0
  for (let i = 0; i < parts.length; i++) {
    const last = i === parts.length - 1
    const ok = await io.writeIf(io.segKey(gen, i), JSON.stringify({ v: LEDGER_V4, i, from, boxes: parts[i], ...(last && Number.isInteger(done) ? { done } : {}) }), null)
    if (!ok) throw new Error(`segment ${i} of a fresh generation already existed`)
    from += parts[i].length
  }
  return { v: LEDGER_V4, gen, segs: parts.length }
}

/** ONE append attempt on a v4 ledger. `seal(entry, index)` → box. → { ok:true, count } | { ok:false, reason:'conflict'|'stale', count? }.
 *  `done`: 'all' | integer | undefined (carried), monotonic, as appendLedger documents. */
/**
 * ⛔ CLOSE A GENERATION BEFORE A REBUILD REPLACES IT (2026-11-07, the implicit-state-machine review). An append writes only the
 * tail segment (or creates the next one) — never the header — so a rebuild's conditional header write cannot see it, and an
 * entry appended between the rebuild's read and its header switch was dropped with the old generation. This closes the old one
 * first, conditionally on what the rebuild read (`expectCount` boxes): the tail is re-written `closed` over the version read
 * (an append that landed there since makes it fail), and an empty `closed` segment is created in the next slot (an append that
 * opened that slot since makes it fail). Then every append meets a closed tail and re-reads the header (appendOnce).
 * → { ok:true, reopen() } (reopen: the generation takes appends again — for a header switch that did not happen) | { ok:false }
 */
// ⛔ A CLOSE IS A LEASE, NOT A LOCK (2026-11-08, the state-machine document, S1): a rebuild that closed the generation and then
// never switched the header — its header write threw, its process was killed, its write hung — left the closed marker for
// ever, and every append after it refused: the room could never be written again. The marker now carries when it was written.
// The rebuild may switch the header only within SWITCH_DEADLINE_MS of it (sessionStore putLedgerV3); an append that meets a
// marker older than REOPEN_AFTER_MS reopens it — by then no rebuild may still switch, so the reopened generation is the room's.
export const SWITCH_DEADLINE_MS = 20_000
export const REOPEN_AFTER_MS = 60_000
export async function closeGeneration (io, header, expectCount, { now = Date.now } = {}) {
  const tail = await readTail(io, header)
  const count = tail ? tail.seg.from + tail.seg.boxes.length : 0
  if (count !== expectCount) return { ok: false, reason: 'changed', count }
  // ⛔ BOTH MARKERS CARRY THE LEASE (2026-11-09, docs/state-machines.md S#13): the tail was marked closed with no time, so a close
  // that died before its sentinel (a throw, a killed process) left a closed tail WITH boxes that no lease could ever reopen.
  const closedAt = now()
  if (tail && !(await io.writeIf(io.segKey(header.gen, tail.i), JSON.stringify({ ...tail.seg, closed: true, closedAt }), tail.etag))) return { ok: false, reason: 'changed' }
  const next = tail ? tail.i + 1 : 0, sentinelKey = io.segKey(header.gen, next)
  const sentinel = { v: LEDGER_V4, i: next, from: count, boxes: [], ...(tail && Number.isInteger(tail.seg.done) ? { done: tail.seg.done } : {}) }
  if (!(await io.writeIf(sentinelKey, JSON.stringify({ ...sentinel, closed: true, closedAt }), null))) return { ok: false, reason: 'changed' } // an append opened that slot: its segment is the tail now, open
  // reopen: the sentinel is the LAST segment, and only the last one's `closed` is read — an open, empty one takes appends again.
  //   ⛔ Only a sentinel that is STILL closed (S#15): past the lease an append may already have reopened it and landed an entry;
  //   a blind rewrite of the empty sentinel erased that acknowledged entry.
  // mayStillSwitch: the rebuild's lease — false once SWITCH_DEADLINE_MS have passed since the close (an append may reopen soon)
  const reopen = async () => {
    const r = await io.read(sentinelKey)
    if (r.body == null) return false
    const seg = JSON.parse(r.body)
    if (!seg.closed) return false // reopened already (by an append past the lease): leave what it holds
    const { closed: _c, closedAt: _a, ...open } = seg
    return io.writeIf(sentinelKey, JSON.stringify(open), r.etag)
  }
  return { ok: true, closedAt, reopen, mayStillSwitch: () => now() - closedAt < SWITCH_DEADLINE_MS }
}

export async function appendOnce (io, header, headerEtag, add, { seal, done, expectCount, now = Date.now } = {}) {
  const tail = await readTail(io, header)
  if (tail && tail.seg.closed) { // a rebuild closed this generation (closeGeneration): re-read the header…
    // …unless the rebuild never switched it and its lease is long over (or the marker predates the lease): reopen, then retry
    // A tail WITH boxes is closed only when the close died before its sentinel (S#13): it reopens the same way. A marker with no
    // time predates the lease (or that half-done close of older code): long over.
    const at = Number(tail.seg.closedAt) || 0
    if (now() - at > REOPEN_AFTER_MS) {
      // ⛔ MOVE THE HEADER FIRST (2026-11-09, S#14): a rebuild that passed mayStillSwitch could have its header write still in
      //   flight; landing after this reopen, it switched the room to a generation without what was appended here. Bumping the
      //   header's rev over the version read makes that late write fail (its tag is gone) and tells the rebuild an edit happened.
      //   A header that moved since (switched, edited) refuses this bump: re-read it, reopen nothing.
      try {
        if (headerEtag && await io.writeIf(io.headerKey, JSON.stringify({ ...header, rev: (Number(header.rev) || 0) + 1 }), headerEtag)) {
          const { closed: _c, closedAt: _a, ...open } = tail.seg
          await io.writeIf(io.segKey(header.gen, tail.i), JSON.stringify(open), tail.etag)
        }
      } catch { /* the next attempt tries again */ }
    }
    return { ok: false, reason: 'conflict' }
  }
  const count = tail ? tail.seg.from + tail.seg.boxes.length : 0
  if (Number.isInteger(expectCount) && count !== expectCount) return { ok: false, reason: 'stale', count }
  const prevDone = tail && Number.isInteger(tail.seg.done) ? tail.seg.done : undefined
  const total = count + add.length
  let nextDone = done === 'all' ? total : Number.isInteger(done) ? Math.min(done, total) : prevDone
  if (Number.isInteger(nextDone) && Number.isInteger(prevDone) && nextDone < prevDone) nextDone = prevDone
  if (!add.length && nextDone === prevDone) return { ok: true, count }
  const boxes = []
  for (let j = 0; j < add.length; j++) { const b = await seal(add[j], count + j); if (b == null) throw new Error('seal_failed'); boxes.push(b) }
  const withDone = (o) => (Number.isInteger(nextDone) ? { ...o, done: nextDone } : o)
  if (!tail) {
    const ok = await io.writeIf(io.segKey(header.gen, 0), JSON.stringify(withDone({ v: LEDGER_V4, i: 0, from: 0, boxes })), null)
    return ok ? { ok: true, count: total } : { ok: false, reason: 'conflict' }
  }
  if (fits(tail.seg, boxes)) {
    const { done: _d, ...rest } = tail.seg
    const ok = await io.writeIf(io.segKey(header.gen, tail.i), JSON.stringify(withDone({ ...rest, boxes: tail.seg.boxes.concat(boxes) })), tail.etag)
    return ok ? { ok: true, count: total } : { ok: false, reason: 'conflict' }
  }
  const i = tail.i + 1
  const ok = await io.writeIf(io.segKey(header.gen, i), JSON.stringify(withDone({ v: LEDGER_V4, i, from: count, boxes })), null)
  if (!ok) return { ok: false, reason: 'conflict' }
  try { await io.writeIf(io.headerKey, JSON.stringify({ ...header, segs: i + 1 }), headerEtag) } catch { /* a hint — readers probe forward */ }
  return { ok: true, count: total }
}

/** Rewrite boxes in place, segment by segment (CAS per segment). `replace(box, index)` → a new box, or null to keep it.
 *  → the number of boxes rewritten. `report` (an object): `incomplete` is set when a segment kept conflicting and was left as it was. */
export async function rewriteSegments (io, header, replace, { tries = 8, report = null } = {}) {
  let n = 0
  for (let i = 0; ; i++) {
    let done = false
    for (let attempt = 0; attempt < tries && !done; attempt++) {
      const r = await io.read(io.segKey(header.gen, i))
      if (r.body == null) return n
      const seg = parseSeg(r.body, i)
      const boxes = seg.boxes.slice(); let k = 0
      for (let j = 0; j < boxes.length; j++) { const nb = await replace(boxes[j], seg.from + j); if (nb != null) { boxes[j] = nb; k++ } }
      if (!k) { done = true; break }
      if (await io.writeIf(io.segKey(header.gen, i), JSON.stringify({ ...seg, boxes }), r.etag)) { n += k; done = true }
    }
    // ⛔ A SEGMENT THAT KEPT CONFLICTING (sync sweep 2026-12-12 #8): the earlier segments are saved, this one is not — the count of what was
    //   saved is positive, and a caller that reads a positive count as "done" reports a change whose later boxes (the replies that quote a
    //   deleted or edited message) were never rewritten. `report.incomplete` says so.
    if (!done) { if (report) report.incomplete = true; return n }
  }
}

/** Move the header's ETag after an in-place edit (a CAS bump of `rev`). The poll tag names the header and the tail, so an
 *  edit in an EARLIER segment would otherwise read as "unchanged" — and a peer refreshes reactions only on "changed,
 *  nothing new" (ledgerView.needsTailResync). → true when bumped. */
export async function touchHeader (io, { tries = 5, mutate = null } = {}) {
  for (let i = 0; i < tries; i++) {
    const r = await io.read(io.headerKey)
    const h = parseV4Header(r.body); if (!h) return false
    const next = typeof mutate === 'function' ? mutate(h) : h // `mutate`: the edit record of what was edited (sessionStore rewriteLedgerEntries), re-applied on each try
    if (await io.writeIf(io.headerKey, JSON.stringify({ ...next, rev: (Number(h.rev) || 0) + 1 }), r.etag)) return true
  }
  return false
}
