/** A minimal SQL adapter boundary. Only parameterized statements accept request data. */
const schema = [
  `CREATE TABLE IF NOT EXISTS proximus_sdk_reviews (workspace TEXT NOT NULL, environment TEXT NOT NULL, request_id TEXT NOT NULL, input_hash TEXT NOT NULL, response TEXT, status INTEGER NOT NULL, created_at BIGINT NOT NULL, PRIMARY KEY (workspace, environment, request_id))`,
  `CREATE TABLE IF NOT EXISTS proximus_sdk_events (workspace TEXT NOT NULL, environment TEXT NOT NULL, integration_id TEXT NOT NULL, event_id TEXT NOT NULL, input_hash TEXT NOT NULL, payload TEXT NOT NULL, received_at BIGINT NOT NULL, PRIMARY KEY (workspace, environment, integration_id, event_id))`
];
export async function openStore({ driver = 'sqlite', filename = 'proximus.sqlite', connectionString, postgresSsl } = {}) {
  let sql;
  if (driver === 'sqlite') {
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(filename);
    db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
    sql = { async query(text, params = []) { return db.prepare(text.replace(/\$\d+/g, '?')).all(...params); }, async close() { db.close(); } };
  } else if (driver === 'postgres') {
    if (!connectionString) throw new Error('PostgreSQL connection string is required.');
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({ connectionString, max: 5, ...(postgresSsl ? { ssl: postgresSsl } : {}) });
    sql = { async query(text, params = []) { return (await pool.query(text, params)).rows; }, async close() { await pool.end(); } };
  } else throw new Error('Supported storage drivers: sqlite, postgres.');
  try { for (const statement of schema) await sql.query(statement); }
  catch (error) { await sql.close(); throw error; }
  return {
    close: sql.close,
    async reserve(workspace, environment, id, hash) {
      const inserted = await sql.query('INSERT INTO proximus_sdk_reviews (workspace,environment,request_id,input_hash,status,created_at) VALUES ($1,$2,$3,$4,409,$5) ON CONFLICT DO NOTHING RETURNING request_id', [workspace, environment, id, hash, Date.now()]);
      if (inserted.length) return { fresh: true };
      const [row] = await sql.query('SELECT * FROM proximus_sdk_reviews WHERE workspace=$1 AND environment=$2 AND request_id=$3', [workspace, environment, id]);
      return { fresh: false, ...row };
    },
    async finish(workspace, environment, id, status, response) {
      await sql.query('UPDATE proximus_sdk_reviews SET status=$1,response=$2 WHERE workspace=$3 AND environment=$4 AND request_id=$5', [status, JSON.stringify(response), workspace, environment, id]);
    },
    async review(workspace, environment, id) {
      const [row] = await sql.query('SELECT * FROM proximus_sdk_reviews WHERE workspace=$1 AND environment=$2 AND request_id=$3', [workspace, environment, id]);
      return row;
    },
    async event(workspace, environment, integration, event, hash) {
      const inserted = await sql.query('INSERT INTO proximus_sdk_events (workspace,environment,integration_id,event_id,input_hash,payload,received_at) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING RETURNING received_at', [workspace, environment, integration, event.event_id, hash, JSON.stringify(event), Date.now()]);
      if (inserted.length) return { fresh: true, received_at: Number(inserted[0].received_at) };
      const [row] = await sql.query('SELECT input_hash,received_at FROM proximus_sdk_events WHERE workspace=$1 AND environment=$2 AND integration_id=$3 AND event_id=$4', [workspace, environment, integration, event.event_id]);
      return { fresh: false, input_hash: row.input_hash, received_at: Number(row.received_at) };
    }
  };
}
