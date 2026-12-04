function classifyDevice(userAgent = '', rawTtl = null, vector = '') {
  const ua = String(userAgent || '').toLowerCase();
  const vec = String(vector || '').toLowerCase();

  if (ua.includes('hping') || vec.includes('icmp') || ua.includes('scapy')) {
    return { os: 'Script / Bot (hping3)', type: 'botnet' };
  }
  if (ua.includes('loic')) {
    return { os: 'Script / Bot (LOIC)', type: 'botnet' };
  }
  if (ua.includes('slowloris') || ua.includes('goldeneye')) {
    return { os: 'Script / Bot (Slowloris)', type: 'botnet' };
  }
  if (ua.includes('apachebench') || ua.includes('ab/')) {
    return { os: 'Script / Bot (ApacheBench)', type: 'botnet' };
  }
  if (ua.includes('python-urllib') || ua.includes('python-requests') || ua.includes('curl/')) {
    return { os: 'Script / Bot (Python / cURL)', type: 'botnet' };
  }
  if (ua.includes('android')) {
    return { os: 'Android 14 (Mobile)', type: 'mobile' };
  }
  if (ua.includes('iphone') || ua.includes('ipad')) {
    return { os: 'iOS 17 (Apple Mobile)', type: 'mobile' };
  }
  if (ua.includes('windows nt 10.0') || ua.includes('win64') || ua.includes('windows')) {
    return { os: 'Windows 11', type: 'desktop' };
  }
  if (ua.includes('macintosh') || ua.includes('mac os x') || ua.includes('darwin')) {
    return { os: 'macOS Sonoma', type: 'desktop' };
  }
  if (ua.includes('ubuntu')) {
    return { os: 'Ubuntu Linux 24.04', type: 'desktop' };
  }
  if (ua.includes('linux') || ua.includes('x11')) {
    return { os: 'Linux (Debian / Kali)', type: 'desktop' };
  }

  if (rawTtl) {
    if (rawTtl > 100) return { os: 'Windows 11 (TCP TTL 128)', type: 'desktop' };
    if (rawTtl > 50) return { os: 'Linux (TCP TTL 64)', type: 'desktop' };
  }

  return { os: 'Windows 11', type: 'desktop' };
}

module.exports = { classifyDevice };
