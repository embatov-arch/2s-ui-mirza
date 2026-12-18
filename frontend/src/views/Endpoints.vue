<template>
  <StatsModal
    :visible="stats.visible"
    :resource="stats.resource"
    :tag="stats.tag"
    @close="stats.visible = false"
  />

  <!-- delete confirmation -->
  <DeleteConfirm :open="del.visible" :loading="deleting" @close="del.visible = false" @confirm="confirmDelete" />

  <div class="page-stack fade-up">
    <div class="toolbar" style="justify-content: center;">
      
      <Btn
        sm
        :loading="testingAll"
        :disabled="testingAll || endpoints.length === 0"
        @click="checkAllEndpoints"
      >
        <Ico name="chart" :size="15" /> {{ $t('actions.testAll') }}
      </Btn>
      <UrlTestTarget />
    </div>

    <div class="entity-grid">
      <EntityCard
        v-for="item in endpoints"
        :key="item.tag"
        :title="item.tag"
        :type="item.type"
        color="var(--cyan)"
        icon="endpoint"
        :rows="cardRows(item)"
      >
        <template #chip>
          <Chip v-if="onlines.includes(item.tag)" color="emerald" dot>{{ $t('online') }}</Chip>
          <Chip v-else>{{ $t('ui.none') }}</Chip>
        </template>
        <template #actions>
          <CardBtn
            icon="bolt"
            border
            :title="$t('ui.delay')"
            :disabled="checkResults[item.tag]?.loading"
            @click="checkEndpoint(item.tag)"
          />
          <CardBtn icon="trash" border danger :title="$t('actions.del')" @click="askDelete(item.tag)" />
          
          <CardBtn
            v-if="dataStore.enableTraffic"
            icon="chart"
            border
            :title="$t('stats.graphTitle')"
            @click="showStats(item.tag)"
          />
        </template>
      </EntityCard>
    </div>
  </div>
</template>

<script lang="ts" setup>
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Data from '@/store/modules/data'
import { useDelayCheck } from '@/plugins/useDelayCheck'
import { Endpoint } from '@/types/endpoints'
import Btn from '@/components/ui/Btn.vue'
import Ico from '@/components/ui/Ico.vue'
import Chip from '@/components/ui/Chip.vue'
import DeleteConfirm from '@/components/ui/DeleteConfirm.vue'
import CardBtn from '@/components/ui/CardBtn.vue'
import EntityCard, { EntityRow } from '@/components/ui/EntityCard.vue'
import UrlTestTarget from '@/components/UrlTestTarget.vue'
import StatsModal from '@/layouts/drawers/StatsModal.vue'

const { t } = useI18n({ useScope: 'global' })
const dataStore = Data()

// ---------------- store data ----------------
const endpoints = computed((): Endpoint[] => <Endpoint[]>dataStore.endpoints)

const endpointTags = computed((): string[] => endpoints.value?.map((o: Endpoint) => o.tag))

const onlines = computed(() => [
  ...dataStore.onlines.inbound ?? [],
  ...dataStore.onlines.outbound ?? [],
])

// ---------------- delay check ----------------
// Endpoints register as outbounds in the core, so the same api/checkOutbound
// latency probe used on the Outbounds page works here unchanged.
const {
  checkResults,
  testingAll,
  check: checkEndpoint,
  checkAll: checkAllEndpoints,
  delayRow,
} = useDelayCheck(() => endpoints.value)

// ---------------- card rows ----------------
const cardRows = (item: any): EntityRow[] => [
  {
    k: t('in.addr'),
    v: item.address?.length > 0 ? item.address[0] : t('ui.none'),
    mono: item.address?.length > 0,
  },
  {
    k: t('in.port'),
    v: item.listen_port > 0 ? item.listen_port : t('ui.none'),
    mono: item.listen_port > 0,
  },
  delayRow(item.tag),
]

// ---------------- drawers / modals ----------------

const stats = ref({ visible: false, resource: 'endpoint', tag: '' })
const showStats = (tag: string) => {
  stats.value.tag = tag
  stats.value.visible = true
}


// ---------------- delete (with confirm) ----------------
const del = ref({ visible: false, tag: '' })
const deleting = ref(false)
const askDelete = (tag: string) => {
  del.value = { visible: true, tag }
}
const confirmDelete = async () => {
  if (del.value.tag.length === 0) return
  deleting.value = true
  const success = await Data().save('endpoints', 'del', del.value.tag)
  if (success) del.value.visible = false
  deleting.value = false
}
</script>
