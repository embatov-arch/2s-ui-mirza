<template>
  <div>
    <SectionLabel style="margin-bottom: 12px;">TUIC</SectionLabel>
    <div class="grid2">
      <Field :label="$t('types.tuic.congControl')">
        <Select v-model="congestionControl">
          <option v-for="c in congestion_controls" :key="c.value" :value="c.value">{{ c.title }}</option>
        </Select>
      </Field>
      <Field v-if="direction == 'in'" :label="$t('types.tuic.authTimeout') + ' (' + $t('date.s') + ')'">
        <input class="input mono" type="number" min="1" v-model.number="auth_timeout" />
      </Field>
    </div>
    <div v-if="zeroRtt" style="display: flex; gap: 24px; flex-wrap: wrap; margin-bottom: 15px;">
      <SwitchLabel v-if="zeroRtt" v-model="zeroRtt" label="0-RTT (unsupported — turn off)" />
    </div>
    <Field :label="$t('types.tuic.hb') + ' (' + $t('date.s') + ')'">
      <input class="input mono" type="number" min="1" v-model.number="heartbeat" />
    </Field>
  </div>
  <QuicFields :data="data" quic />
</template>

<script lang="ts" setup>
import Select from '@/components/ui/Select.vue'
import { computed } from 'vue'
import QuicFields from '@/components/forms/out/QuicFields.vue'
import Field from '@/components/ui/Field.vue'
import SectionLabel from '@/components/ui/SectionLabel.vue'
import SwitchLabel from '@/components/ui/SwitchLabel.vue'

const props = defineProps<{ data: any; direction?: string }>()

const congestionControl = computed({
  get: (): string => props.data.congestion_control || 'bbr',
  set: (v: string) => {
    if (v === '') delete props.data.congestion_control
    else props.data.congestion_control = v
  },
})

const congestion_controls = [
  { value: 'bbr', title: 'Mirza BBRv2' },
  { value: 'cubic', title: 'Cubic' },
  { value: 'new_reno', title: 'New Reno' },
]

const zeroRtt = computed({
  get: (): boolean => props.data.zero_rtt_handshake ?? false,
  set: (v: boolean) => { if (!v) delete props.data.zero_rtt_handshake },
})

const auth_timeout = computed({
  get: (): any => (props.data.auth_timeout ? parseInt(props.data.auth_timeout.replace('s', '')) : ''),
  set: (v: number) => { props.data.auth_timeout = v ? v + 's' : '' },
})

const heartbeat = computed({
  get: (): any => (props.data.heartbeat ? parseInt(props.data.heartbeat.replace('s', '')) : ''),
  set: (v: number) => { props.data.heartbeat = v ? v + 's' : '' },
})
</script>
