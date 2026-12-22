import { randomUUID } from 'node:crypto';
import { DatabaseSync, type StatementSync } from 'node:sqlite';

export type JobStatus = 'queued' | 'running' | 'completed' | 'failed';

export interface JobRecord<TResult = unknown> {
  id: string;
  url: string;
  options?: Record<string, unknown>;
  status: JobStatus;
  result?: TResult;
  error?: string;
  createdAt: number;
  updatedAt: number;
}

export interface SqliteJobQueueOptions {
  dbPath?: string;
  concurrency?: number;
}

interface JobRow {
  id: string;
  url: string;
  options_json: string | null;
  status: JobStatus;
  result_json: string | null;
  error: string | null;
  created_at: number;
  updated_at: number;
}

function toRecord<TResult = unknown>(row: JobRow): JobRecord<TResult> {
  const rec: JobRecord<TResult> = {
    id: row.id,
    url: row.url,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
  if (row.options_json !== null) rec.options = JSON.parse(row.options_json) as Record<string, unknown>;
  if (row.result_json !== null) rec.result = JSON.parse(row.result_json) as TResult;
  if (row.error !== null) rec.error = row.error;
  return rec;
}

export class SqliteJobQueue {
  private readonly db: DatabaseSync;
  private readonly concurrency: number;
  private readonly inFlight = new Set<Promise<void>>();
  private processor: ((job: JobRecord) => Promise<unknown>) | null = null;
  private closed = false;

  private readonly stmtInsert: StatementSync;
  private readonly stmtGet: StatementSync;
  private readonly stmtList: StatementSync;
  private readonly stmtRecover: StatementSync;
  private readonly stmtClaim: StatementSync;
  private readonly stmtComplete: StatementSync;
  private readonly stmtFail: StatementSync;

  constructor(options: SqliteJobQueueOptions = {}) {
    const dbPath = options.dbPath ?? ':memory:';
    this.concurrency = Math.max(1, options.concurrency ?? 2);
    this.db = new DatabaseSync(dbPath);

    if (dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
    }

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS jobs (
        id TEXT PRIMARY KEY,
        url TEXT NOT NULL,
        options_json TEXT,
        status TEXT NOT NULL,
        result_json TEXT,
        error TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON jobs (status, created_at);
    `);

    this.stmtInsert = this.db.prepare(
      'INSERT INTO jobs (id, url, options_json, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
    );
    this.stmtGet = this.db.prepare('SELECT * FROM jobs WHERE id = ?');
    this.stmtList = this.db.prepare('SELECT * FROM jobs ORDER BY created_at DESC, rowid DESC LIMIT ?');
    this.stmtRecover = this.db.prepare("UPDATE jobs SET status = 'queued', updated_at = ? WHERE status = 'running'");
    this.stmtClaim = this.db.prepare(`
      UPDATE jobs SET status = 'running', updated_at = ?
      WHERE id = (SELECT id FROM jobs WHERE status = 'queued' ORDER BY created_at ASC, rowid ASC LIMIT 1)
      RETURNING *
    `);
    this.stmtComplete = this.db.prepare(
      "UPDATE jobs SET status = 'completed', result_json = ?, error = NULL, updated_at = ? WHERE id = ?",
    );
    this.stmtFail = this.db.prepare(
      "UPDATE jobs SET status = 'failed', error = ?, updated_at = ? WHERE id = ?",
    );
  }

  enqueue(url: string, options?: Record<string, unknown>): JobRecord {
    const id = randomUUID();
    const now = Date.now();
    const optionsJson = options !== undefined ? JSON.stringify(options) : null;
    this.stmtInsert.run(id, url, optionsJson, 'queued', now, now);
    this.drain();
    return {
      id,
      url,
      ...(options !== undefined ? { options } : {}),
      status: 'queued',
      createdAt: now,
      updatedAt: now,
    };
  }

  get<TResult = unknown>(id: string): JobRecord<TResult> | null {
    const row = this.stmtGet.get(id) as JobRow | undefined;
    return row ? toRecord<TResult>(row) : null;
  }

  list(limit = 50): JobRecord[] {
    const rows = this.stmtList.all(limit) as unknown as JobRow[];
    return rows.map((r) => toRecord(r));
  }

  start(processor: (job: JobRecord) => Promise<unknown>): void {
    // Crash recovery: re-queue any jobs left running before an unclean shutdown
    this.stmtRecover.run(Date.now());
    this.processor = processor;
    this.drain();
  }

  drain(): void {
    const processor = this.processor;
    if (!processor || this.closed) return;

    while (this.inFlight.size < this.concurrency && !this.closed) {
      const row = this.stmtClaim.get(Date.now()) as JobRow | undefined;
      if (!row) break;

      const job = toRecord(row);
      const task = Promise.resolve()
        .then(() => processor(job))
        .then(
          (result) => {
            const json = result === undefined ? null : JSON.stringify(result);
            this.stmtComplete.run(json, Date.now(), job.id);
          },
          (err: unknown) => {
            const msg = err instanceof Error ? err.message : String(err);
            this.stmtFail.run(msg, Date.now(), job.id);
          },
        )
        .finally(() => {
          this.inFlight.delete(task);
          if (!this.closed) this.drain();
        });

      this.inFlight.add(task);
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await Promise.allSettled([...this.inFlight]);
    this.db.close();
  }
}
