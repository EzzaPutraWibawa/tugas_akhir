const { queryAll, queryRun } = require('../shared/db/client');

const settingsRepo = {
  async getSettings() {
    const rows = await queryAll('SELECT key, value FROM settings');
    const config = {};
    for (const r of rows) {
      config[r.key] = r.value;
    }
    return config;
  },

  async setSetting(key, value) {
    await queryRun(
      `INSERT INTO settings (key, value) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      [key, String(value)]
    );
  }
};

module.exports = settingsRepo;
