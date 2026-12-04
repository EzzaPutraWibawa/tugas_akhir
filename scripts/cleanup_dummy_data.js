/**
 * Cleanup script for ServerPulse database.
 * Removes unit-test, static simulation, and optional legacy hardcoded (192.168.56.105) records.
 *
 * Usage:
 *   node scripts/cleanup_dummy_data.js --dry-run
 *   node scripts/cleanup_dummy_data.js
 *   node scripts/cleanup_dummy_data.js --include-legacy-hardcoded --dry-run
 *   node scripts/cleanup_dummy_data.js --include-legacy-hardcoded
 */

const DB = require('../db');

const DUMMY_ATTACK_TYPE = 'Distributed Heterogeneous DDoS Flood (L3, L4, L7)';
const LEGACY_HARDCODED_IP = '192.168.56.105';

async function main() {
  const isDryRun = process.argv.includes('--dry-run');
  const includeLegacy = process.argv.includes('--include-legacy-hardcoded');
  await DB.init();
  const client = DB.getClient();
  const conn = DB.getConnectionInfo();

  console.log('====================================================');
  console.log(`[CLEANUP] ServerPulse Cleanup Dummy & Test Data (${conn.mode})`);
  console.log(`   Mode  : ${isDryRun ? 'DRY-RUN (tidak mengubah data)' : 'EXECUTE (hapus permanen)'}`);
  console.log(`   Legacy: ${includeLegacy ? `INCLUDE ${LEGACY_HARDCODED_IP} / 192.168.56.*` : 'SKIPPED'}`);
  console.log('====================================================');

  const testIncCountRes = await client.execute({
    sql: `SELECT COUNT(*) as c FROM ddos_incidents
          WHERE incident_id LIKE 'UNIT-TEST-%'
             OR incident_id LIKE 'TEST-SOC-%'
             OR incident_id LIKE 'SIM-%'
             OR attack_type = ?`,
    args: [DUMMY_ATTACK_TYPE]
  });

  const testAttCountRes = await client.execute({
    sql: `SELECT COUNT(*) as c FROM attacker_profiles
          WHERE incident_id LIKE 'UNIT-TEST-%'
             OR incident_id LIKE 'TEST-SOC-%'
             OR incident_id LIKE 'SIM-%'
             OR incident_id IN (
               SELECT incident_id FROM ddos_incidents WHERE attack_type = ? OR incident_id LIKE 'SIM-%'
             )`,
    args: [DUMMY_ATTACK_TYPE]
  });

  let legacyAttToDelete = 0;
  let legacyIncToDelete = 0;
  if (includeLegacy) {
    const legAttRes = await client.execute({
      sql: 'SELECT COUNT(*) as c FROM attacker_profiles WHERE ip_address = ?',
      args: [LEGACY_HARDCODED_IP]
    });
    const legIncRes = await client.execute({
      sql: `SELECT COUNT(*) as c FROM ddos_incidents
            WHERE ai_summary LIKE '%192.168.56.%'
               OR incident_id IN (SELECT DISTINCT incident_id FROM attacker_profiles WHERE ip_address = ?)`,
      args: [LEGACY_HARDCODED_IP]
    });
    legacyAttToDelete = Number(legAttRes.rows[0]?.c || 0);
    legacyIncToDelete = Number(legIncRes.rows[0]?.c || 0);
  }

  const expiredSessionsRes = await client.execute({
    sql: 'SELECT COUNT(*) as c FROM admin_sessions WHERE expires_at < ?',
    args: [Date.now()]
  });

  const incToDelete = Number(testIncCountRes.rows[0]?.c || 0);
  const attToDelete = Number(testAttCountRes.rows[0]?.c || 0);
  const sessToDelete = Number(expiredSessionsRes.rows[0]?.c || 0);

  console.log(` -> ddos_incidents (unit-test & simulasi): ${incToDelete} baris`);
  console.log(` -> attacker_profiles (unit-test & simulasi): ${attToDelete} baris`);
  if (includeLegacy) {
    console.log(` -> ddos_incidents (arsip hardcoded 192.168.56.*): ${legacyIncToDelete} baris`);
    console.log(` -> attacker_profiles (arsip hardcoded ${LEGACY_HARDCODED_IP}): ${legacyAttToDelete} baris`);
  }
  console.log(` -> admin_sessions (kedaluwarsa): ${sessToDelete} baris`);

  if (isDryRun) {
    console.log('\n[DRY-RUN] Tidak ada perubahan yang ditulis.');
    return;
  }

  const ops = [
    {
      sql: `DELETE FROM attacker_profiles
            WHERE incident_id LIKE 'UNIT-TEST-%'
               OR incident_id LIKE 'TEST-SOC-%'
               OR incident_id LIKE 'SIM-%'
               OR incident_id IN (
                 SELECT incident_id FROM ddos_incidents WHERE attack_type = ? OR incident_id LIKE 'SIM-%'
               )`,
      args: [DUMMY_ATTACK_TYPE]
    },
    {
      sql: `DELETE FROM ddos_incidents
            WHERE incident_id LIKE 'UNIT-TEST-%'
               OR incident_id LIKE 'TEST-SOC-%'
               OR incident_id LIKE 'SIM-%'
               OR attack_type = ?`,
      args: [DUMMY_ATTACK_TYPE]
    },
    {
      sql: 'DELETE FROM admin_sessions WHERE expires_at < ?',
      args: [Date.now()]
    }
  ];

  if (includeLegacy) {
    // Delete matching legacy ddos_incidents first while attacker_profiles subquery still resolves
    ops.unshift(
      {
        sql: `DELETE FROM ddos_incidents
              WHERE ai_summary LIKE '%192.168.56.%'
                 OR incident_id IN (SELECT DISTINCT incident_id FROM attacker_profiles WHERE ip_address = ?)`,
        args: [LEGACY_HARDCODED_IP]
      }
    );
    ops.push({
      sql: 'DELETE FROM attacker_profiles WHERE ip_address = ?',
      args: [LEGACY_HARDCODED_IP]
    });
  }

  await client.batch(ops, 'write');

  const remInc = await client.execute('SELECT COUNT(*) as c FROM ddos_incidents');
  const remAtt = await client.execute('SELECT COUNT(*) as c FROM attacker_profiles');
  console.log(`\n[OK] Pembersihan selesai!`);
  console.log(`   Sisa ddos_incidents   : ${Number(remInc.rows[0]?.c || 0)} baris`);
  console.log(`   Sisa attacker_profiles: ${Number(remAtt.rows[0]?.c || 0)} baris`);
}

main().catch((err) => {
  console.error('[FAIL] Cleanup gagal:', err);
  process.exit(1);
});
