# -*- coding: utf-8 -*-
# Description: Lightweight Nginx stub_status collector for Debian 12 Netdata
# SPDX-License-Identifier: GPL-3.0-or-later

import re
from urllib.request import Request, urlopen

from bases.FrameworkServices.SimpleService import SimpleService

update_every = 1

ORDER = [
    'requests',
    'connections',
]

CHARTS = {
    'requests': {
        'options': [None, 'Nginx Requests Rate', 'requests/s', 'requests', 'nginx_local.requests', 'line'],
        'lines': [
            ['requests', 'requests', 'incremental'],
        ],
    },
    'connections': {
        'options': [None, 'Nginx Active Connections', 'connections', 'connections', 'nginx_local.connections', 'line'],
        'lines': [
            ['active', 'active', 'absolute'],
            ['reading', 'reading', 'absolute'],
            ['writing', 'writing', 'absolute'],
            ['waiting', 'waiting', 'absolute'],
        ],
    },
}

STATUS_RE = re.compile(
    r'Active connections:\s*(\d+)\s+server accepts handled requests\s+\d+\s+\d+\s+(\d+)\s+'
    r'Reading:\s*(\d+)\s+Writing:\s*(\d+)\s+Waiting:\s*(\d+)',
    re.MULTILINE,
)


class Service(SimpleService):
    def __init__(self, configuration=None, name=None):
        SimpleService.__init__(self, configuration=configuration, name=name)
        self.order = ORDER
        self.definitions = CHARTS
        self.url = self.configuration.get('url', 'http://127.0.0.1:18080/stub_status')

    def _fetch_status(self):
        req = Request(self.url, headers={'User-Agent': 'Netdata-ServerPulse/1.0'})
        with urlopen(req, timeout=2) as resp:
            return resp.read().decode('utf-8', errors='replace')

    def check(self):
        try:
            body = self._fetch_status()
            return bool(STATUS_RE.search(body))
        except Exception as err:
            self.error('stub_status check failed: %s' % err)
            return False

    def get_data(self):
        try:
            body = self._fetch_status()
            match = STATUS_RE.search(body)
            if not match:
                return None
            return {
                'active': int(match.group(1)),
                'requests': int(match.group(2)),
                'reading': int(match.group(3)),
                'writing': int(match.group(4)),
                'waiting': int(match.group(5)),
            }
        except Exception as err:
            self.error('stub_status fetch failed: %s' % err)
            return None
