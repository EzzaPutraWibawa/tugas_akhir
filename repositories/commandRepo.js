const { queryAll, queryRun } = require('../shared/db/client');

const commandRepo = {
  async enqueueRemoteCommand({ server_id, action, level = 0 }) {
    const now = Date.now();
    const res = await queryRun(
      `INSERT INTO remote_commands (server_id, action, level, status, created_at)
       VALUES (?, ?, ?, 'PENDING', ?)`,
      [server_id, action, Number(level) || 0, now]
    );
    return {
      id: Number(res.lastInsertRowid || 0),
      server_id,
      action,
      level: Number(level) || 0,
      status: 'PENDING',
      created_at: now
    };
  },

  async getPendingRemoteCommands(serverId) {
    return queryAll(
      `SELECT id, server_id, action, level, status, created_at
       FROM remote_commands
       WHERE server_id = ? AND status = 'PENDING'
       ORDER BY id ASC
       LIMIT 5`,
      [serverId]
    );
  },

  async ackRemoteCommand(id, serverId, status = 'COMPLETED', result = {}) {
    await queryRun(
      `UPDATE remote_commands
       SET status = ?, result_json = ?, executed_at = ?
       WHERE id = ? AND server_id = ?`,
      [status, typeof result === 'string' ? result : JSON.stringify(result), Date.now(), Number(id), serverId]
    );
  }
};

module.exports = commandRepo;
