function escapeCsv(val) {
  if (val === null || val === undefined) return '""';
  return `"${String(val).replace(/"/g, '""')}"`;
}

function buildIncidentsCsv(incData) {
  const headers = [
    'ID', 'Incident ID', 'Server ID', 'Server IP', 'Jenis Serangan', 'Level Mitigasi',
    'Confidence', 'Status', 'Detected At (ms)', 'Mitigated At (ms)', 'Recovered At (ms)',
    'MTTM (ms)', 'MTTR (ms)', 'Playbook Duration (ms)', 'Created At (ms)'
  ];
  const rows = [headers.map(escapeCsv).join(',')];
  for (const r of incData) {
    rows.push([
      escapeCsv(r.id), escapeCsv(r.incident_id), escapeCsv(r.server_id), escapeCsv(r.server_ip),
      escapeCsv(r.attack_type), escapeCsv(r.mitigation_level), escapeCsv(r.confidence_score),
      escapeCsv(r.status), escapeCsv(r.detected_at), escapeCsv(r.mitigated_at),
      escapeCsv(r.recovered_at), escapeCsv(r.mttm_ms), escapeCsv(r.mttr_ms),
      escapeCsv(r.playbook_duration_ms), escapeCsv(r.created_at)
    ].join(','));
  }
  return '\uFEFF' + rows.join('\r\n');
}

function buildAttackersCsv(data) {
  const headers = [
    'ID', 'Incident ID', 'IP Penyerang', 'Negara', 'Kode Negara', 'ISP / Provider',
    'Nomor ASN', 'Organisasi ASN', 'Port Sasaran', 'Device / OS Penyerang',
    'Kategori Device', 'Vektor Serangan', 'Total Hits', 'Hari Penyerangan',
    'Tanggal Penyerangan', 'Jam Penyerangan', 'Tindakan Mitigasi', 'User Agent'
  ];
  const rows = [headers.map(escapeCsv).join(',')];
  for (const r of data) {
    rows.push([
      escapeCsv(r.id), escapeCsv(r.incident_id), escapeCsv(r.ip_address), escapeCsv(r.country),
      escapeCsv(r.country_code), escapeCsv(r.isp), escapeCsv(r.asn_number), escapeCsv(r.asn_org),
      escapeCsv(r.target_port), escapeCsv(r.device_os), escapeCsv(r.device_type),
      escapeCsv(r.attack_vector), escapeCsv(r.request_count), escapeCsv(r.day_name),
      escapeCsv(r.attack_date), escapeCsv(r.attack_time), escapeCsv(r.action_taken),
      escapeCsv(r.user_agent)
    ].join(','));
  }
  return '\uFEFF' + rows.join('\r\n');
}

module.exports = {
  buildIncidentsCsv,
  buildAttackersCsv
};
