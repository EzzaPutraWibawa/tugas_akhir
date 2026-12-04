function getIndonesianDateTime(timestamp = Date.now()) {
  const d = new Date(timestamp);
  const days = ['Minggu', 'Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu'];
  const day_name = days[d.getDay()];

  const pad = (n) => String(n).padStart(2, '0');
  const year = d.getFullYear();
  const month = pad(d.getMonth() + 1);
  const date = pad(d.getDate());
  const hours = pad(d.getHours());
  const minutes = pad(d.getMinutes());
  const seconds = pad(d.getSeconds());

  return {
    day_name,
    attack_date: `${year}-${month}-${date}`,
    attack_time: `${hours}:${minutes}:${seconds} WIB`,
    attack_hour: d.getHours()
  };
}

module.exports = { getIndonesianDateTime };
