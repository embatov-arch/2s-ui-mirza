<template>
  <Field :label="$t('ui.uuid')">
    <KeyInput v-model="data.uuid" @regenerate="data.uuid = RandomUtil.randomUUID()" />
  </Field>
  <div class="grid2" style="margin-bottom: 15px;">
    <Field :label="$t('types.pw')" :mb="0">
      <input class="input mono" type="password" v-model="data.password" />
    </Field>
    <Network :data="data" />
    <Field label="UDP Relay Mode" :mb="0">
      <Select v-model="udpRelayMode">
        <option value="native">Native DATAGRAM</option>
        <option value="uot">UDP Over Stream (UoT)</option>
        <option v-if="data.udp_relay_mode === 'quic'" value="quic" disabled>quic (unsupported — change mode)</option>
      </Select>
    </Field>
    <Field :label="$t('types.tuic.congControl')" :mb="0">
      <Select v-model="congestionControl">
        <option v-for="c in congestionControls" :key="c.value" :value="c.value">{{ c.title }}</option>
      </Select>
    </Field>
    <Field :label="$t('types.tuic.hb') + ' (' + $t('date.s') + ')'" :mb="0">
      <input class="input mono" type="number" min="1" v-model.number="heartbeat" />
    </Field>
  </div>
  <div v-if="zeroRtt" style="display: flex; gap: 20px; flex-wrap: wrap; margin-bottom: 15px;">
    <SwitchLabel v-if="zeroRtt" v-model="zeroRtt" label="0-RTT (unsupported — turn off)" />
  </div>
  <QuicFields :data="data" quic />
</template>

<script lang="ts" setup>
import Select from '@/components/ui/Select.vue'
import { computed } from 'vue'
import QuicFields from '../QuicFields.vue'
import RandomUtil from '@/plugins/randomUtil'
import Field from '@/components/ui/Field.vue'
import KeyInput from '@/components/ui/KeyInput.vue'
import SwitchLabel from '@/components/ui/SwitchLabel.vue'
import Network from '../Network.vue'

const props = defineProps<{ data: any }>()

const congestionControl = computed({
  get: (): string => props.data.congestion_control || 'bbr',
  set: (v: string) => {
    if (v === '') delete props.data.congestion_control
    else props.data.congestion_control = v
  },
})

const congestionControls = [
  { value: 'bbr', title: 'Mirza BBRv2' },
  { value: 'cubic', title: 'Cubic' },
  { value: 'new_reno', title: 'New Reno' },
]

const udpRelayMode = computed({
  get: (): string => props.data.udp_relay_mode === 'quic' ? 'quic' : props.data.udp_over_stream ? 'uot' : 'native',
  set: (v: string) => {
    delete props.data.udp_relay_mode
    delete props.data.udp_over_stream
    if (v === 'uot') props.data.udp_over_stream = true
    else if (v === 'native') props.data.udp_relay_mode = 'native'
  },
})
const zeroRtt = computed({
  get: () => props.data.zero_rtt_handshake ?? false,
  set: (v: boolean) => { if (!v) delete props.data.zero_rtt_handshake },
})
const heartbeat = computed({
  get: () => props.data.heartbeat ? parseInt(props.data.heartbeat.replace('s', '')) : '',
  set: (v: number) => { props.data.heartbeat = v ? v + 's' : '' },
})
</script>
