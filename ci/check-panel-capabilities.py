#!/usr/bin/env python3
from pathlib import Path
import re
root=Path('frontend/src')
for kind in ('inbounds','outbounds'):
 s=(root/'types'/f'{kind}.ts').read_text()
 assert not re.search(r"^  (?:VMess|Hysteria):",s,re.M),kind
 assert not re.search(r"^  (?:vmess|hysteria):",s,re.M),kind
 assert "bbr_profile?:" not in s,kind
for path in root.rglob('*.vue'):
 s=path.read_text()
 assert not re.search(r'\b(?:inTypes|InTypes|outTypes|OutTypes)\.(?:VMess|Hysteria)\b',s),path
 assert 'v-model="bbrProfile"' not in s,path
for p in ('in/Hysteria.vue','out/protocols/Hysteria.vue','out/protocols/Vmess.vue'):
 assert not (root/'components/forms'/p).exists(),p
s=(root/'components/forms/in/Naive.vue').read_text()
assert not any(v in s for v in ("value: 'bbr2'", "value: 'bbr_standard'", "value: 'bbr2_variant'"))
s=(root/'components/forms/out/protocols/Tuic.vue').read_text()
assert '<option value="quic">' not in s
assert 'v-if="zeroRtt" v-model="zeroRtt"' in s
print('MIRZA_PANEL_CAPABILITIES=PASS')
