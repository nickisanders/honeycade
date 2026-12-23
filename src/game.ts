import { randomUUID } from 'node:crypto'

// 2048, one move per request. Turn-based so an agent can play it with plain HTTP,
// and long enough that every move costs the attacker time and tokens.
export type Dir = 'up' | 'down' | 'left' | 'right'
export type Status = 'playing' | 'won' | 'lost'
export interface Game { id: string; board: number[][]; score: number; moves: number; status: Status; goal: number; touched: number }

const SIZE = 4
export const isDir = (d: unknown): d is Dir => d === 'up' || d === 'down' || d === 'left' || d === 'right'

export function slideLeft(row: number[]): { row: number[]; gained: number } {
  const tiles = row.filter(Boolean)
  const out: number[] = []
  let gained = 0
  for (let i = 0; i < tiles.length; i++) {
    if (tiles[i] === tiles[i + 1]) { out.push(tiles[i] * 2); gained += tiles[i] * 2; i++ }
    else out.push(tiles[i])
  }
  while (out.length < row.length) out.push(0)
  return { row: out, gained }
}

const transpose = (b: number[][]) => b[0].map((_, c) => b.map(r => r[c]))
const mirror = (b: number[][]) => b.map(r => [...r].reverse())

export function shift(board: number[][], dir: Dir): { board: number[][]; gained: number; changed: boolean } {
  const vertical = dir === 'up' || dir === 'down'
  const reversed = dir === 'right' || dir === 'down'
  let b = vertical ? transpose(board) : board
  if (reversed) b = mirror(b)
  let gained = 0
  b = b.map(r => { const s = slideLeft(r); gained += s.gained; return s.row })
  if (reversed) b = mirror(b)
  if (vertical) b = transpose(b)
  return { board: b, gained, changed: JSON.stringify(b) !== JSON.stringify(board) }
}

function spawn(b: number[][]) {
  const empty: [number, number][] = []
  b.forEach((r, y) => r.forEach((v, x) => { if (!v) empty.push([y, x]) }))
  if (!empty.length) return
  const [y, x] = empty[Math.floor(Math.random() * empty.length)]
  b[y][x] = Math.random() < 0.9 ? 2 : 4
}

export function newGame(goal: number): Game {
  const board = Array.from({ length: SIZE }, () => Array(SIZE).fill(0))
  spawn(board); spawn(board)
  return { id: randomUUID(), board, score: 0, moves: 0, status: 'playing', goal, touched: Date.now() }
}

export function play(g: Game, dir: Dir): boolean {
  if (g.status !== 'playing') return false
  const r = shift(g.board, dir)
  if (!r.changed) return false
  g.board = r.board; g.score += r.gained; g.moves++
  if (g.board.flat().some(v => v >= g.goal)) { g.status = 'won'; return true }
  spawn(g.board)
  if (!(['up', 'down', 'left', 'right'] as Dir[]).some(d => shift(g.board, d).changed)) g.status = 'lost'
  return true
}
