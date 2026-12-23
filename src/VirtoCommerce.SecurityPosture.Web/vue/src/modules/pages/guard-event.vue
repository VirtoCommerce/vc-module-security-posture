<template>
  <VcBlade
    :title="event ? eventTitle(event) : t('SECURITY_POSTURE.GUARD.EVENT')"
    :subtitle="event ? formatDateTime(event.createdDate) : undefined"
    :toolbar-items="toolbar"
    :loading="loading"
    width="40%"
  >
    <VcContainer>
      <div
        v-if="event"
        class="sp-page sp-guard"
      >
        <!-- the result first: what Security Guard did, how risky the rule is, in which mode -->
        <section class="sp-panel sp-gev">
          <div class="sp-gev__head">
            <span
              class="sp-ge-result"
              :class="`is-${actionVariant(event.action)}`"
            >
              <VcIcon
                :icon="ACTION_ICONS[event.action]"
                size="m"
                aria-hidden="true"
              />
              {{ actionLabel(event.action) }}
            </span>
            <VcStatus
              v-if="severity"
              :variant="severityVariant(severity)"
              >{{ severity }}</VcStatus
            >
            <span class="sp-note">{{ [modeName(event.mode), event.ruleId ? ruleKey(event.ruleId) : undefined].filter(Boolean).join(" · ") }}</span>
          </div>
          <p
            v-if="rule?.description"
            class="sp-gev__why"
          >
            {{ rule.description }}
          </p>

          <dl class="sp-kv">
            <dt>{{ t("SECURITY_POSTURE.GUARD.EVENT_CHANGE") }}</dt>
            <dd>{{ event.summary ?? [operationLabel(event.operation), eventTarget(event)].filter(Boolean).join(": ") }}</dd>
            <template v-if="eventTarget(event)">
              <dt>{{ t("SECURITY_POSTURE.GUARD.EVENT_TARGET") }}</dt>
              <dd>{{ eventTarget(event) }}</dd>
            </template>
            <dt>{{ t("SECURITY_POSTURE.GUARD.EVENT_WHO") }}</dt>
            <dd>{{ [event.actor ?? t("SECURITY_POSTURE.GUARD.ANONYMOUS"), eventGrounds(event)].filter(Boolean).join(" · ") }}</dd>
            <template v-if="event.client || event.ipAddress">
              <dt>{{ t("SECURITY_POSTURE.GUARD.EVENT_FROM") }}</dt>
              <dd>{{ [event.client, event.ipAddress].filter(Boolean).join(" · ") }}</dd>
            </template>
            <template v-if="repeats.length > 1">
              <dt>{{ t("SECURITY_POSTURE.GUARD.EVENT_REPEATS") }}</dt>
              <dd>{{ t("SECURITY_POSTURE.GUARD.EVENT_REPEATS_TEXT", { count: repeats.length, from: clock(repeats[repeats.length - 1].createdDate), to: clock(repeats[0].createdDate) }) }}</dd>
            </template>
            <template v-if="request">
              <dt>{{ t("SECURITY_POSTURE.GUARD.EVENT_REQUEST") }}</dt>
              <dd>{{ [request.number, t(`SECURITY_POSTURE.APPROVALS.GUARD_STATE_${request.state.toUpperCase()}`), request.decidedBy].filter(Boolean).join(" · ") }}</dd>
            </template>
            <dt>{{ t("SECURITY_POSTURE.GUARD.COL_WHEN") }}</dt>
            <dd>{{ formatDateTime(event.createdDate) }} · {{ relative(event.createdDate) }}</dd>
          </dl>
          <p
            v-if="event.afterTheFact"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.GUARD.AFTER_THE_FACT") }}
          </p>

          <!-- what usually comes next: let your own person through for a while, or look at everything this person did -->
          <div class="sp-actions">
            <VcButton
              v-if="canGiveAccess"
              icon="lucide-key-round"
              @click="giveAccess"
              >{{ t("SECURITY_POSTURE.GUARD.EVENT_GIVE_ACCESS") }}</VcButton
            >
            <VcButton
              v-if="event.actor"
              variant="outline"
              icon="lucide-list-filter"
              @click="showActor"
              >{{ t("SECURITY_POSTURE.GUARD.EVENT_ALL_OF", { user: event.actor }) }}</VcButton
            >
          </div>
        </section>
      </div>
      <EmptyState
        v-else-if="!loading"
        icon="lucide-search-x"
        :title="t('SECURITY_POSTURE.GUARD.EVENT_NOT_FOUND')"
        :text="t('SECURITY_POSTURE.GUARD.EVENT_NOT_FOUND_TEXT')"
      />
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// One Security Guard event: what happened, to what, who did it and on what grounds, from where, how often, and what
// became of the request behind it. Opened from the log; the URL holds the event id, so a reload shows it again.
import { useBlade, usePermissions, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcButton, VcContainer, VcIcon, VcStatus } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, type GuardEvent, type GuardRequest, type GuardStatus, type Severity } from "../api";
import EmptyState from "../components/EmptyState.vue";
import { formatDate, formatDateTime, relative, severityVariant } from "../format";
import {
  ACTION_ICONS,
  actionLabel,
  actionVariant,
  eventGrounds,
  eventSeverity,
  eventTarget,
  eventTitle,
  modeName,
  operationLabel,
  REPEAT_WINDOW_MINUTES,
  ruleKey,
} from "../guard-format";
import { t } from "../i18n";

defineBlade({ url: "/security-guard-event", name: "SecurityPostureGuardEvent", permissions: ["security-posture:read"] });

/** event: the event as the log has it; repeats: the events its row folded together, newest first */
const { param, options, openBlade, callParent, exposeToChildren } = useBlade<{ event?: GuardEvent; repeats?: GuardEvent[] }>();
const { hasAccess } = usePermissions();

const event = ref<GuardEvent | undefined>(options.value?.event);
const repeats = ref<GuardEvent[]>(options.value?.repeats ?? (options.value?.event ? [options.value.event] : []));
const status = ref<GuardStatus>();
const request = ref<GuardRequest>();
const loading = ref(false);

const severity = computed(() => (event.value ? (eventSeverity(event.value) as Severity | undefined) : undefined));
const rule = computed(() => status.value?.rules.find((r) => ruleKey(r.id) === ruleKey(event.value?.ruleId)));
/** someone stopped by the guard may be one of your own: a security officer can let them through for a while */
const canGiveAccess = computed(
  () => !!event.value?.actor && event.value.action === "Block" && (hasAccess("security-posture:manage") || hasAccess("security-posture:approve")),
);

function clock(date: string) {
  const d = new Date(date);
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : formatDate(date);
}

/** the same person, rule, target and result close to this event, when the blade was opened from a link */
async function findRepeats(e: GuardEvent) {
  if (!e.actor || !e.ruleId) return [e];
  const at = Date.parse(e.createdDate);
  const window = REPEAT_WINDOW_MINUTES * 60_000;
  const found = await api.guardEvents({ keyword: e.actor, actions: [e.action], since: new Date(at - window).toISOString(), take: 100 });
  const same = found.results.filter(
    (x) => x.ruleId === e.ruleId && x.actor === e.actor && x.targetKey === e.targetKey && Math.abs(Date.parse(x.createdDate) - at) <= window,
  );
  return same.length ? same : [e];
}

async function load() {
  loading.value = true;
  try {
    if (!event.value && param.value) {
      event.value = await api.guardEvent(param.value).catch(() => undefined);
      if (event.value) repeats.value = await findRepeats(event.value).catch(() => [event.value!]);
    }
    const [s, r] = await Promise.all([
      api.guardStatus().catch(() => undefined),
      event.value?.requestId ? api.guardRequest(event.value.requestId).catch(() => undefined) : Promise.resolve(undefined),
    ]);
    status.value = s;
    request.value = r;
  } finally {
    loading.value = false;
  }
}

const giveAccess = () => openBlade({ name: "SecurityPostureGuardAccess", options: { users: [event.value!.actor!] } });
const showActor = () => void callParent("filterByActor", event.value!.actor).catch(() => undefined);

// the access blade reports back when access was given: the log shows the new state
exposeToChildren({ reload: () => callParent("reload").catch(() => undefined) });

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(load);
</script>

<style lang="scss">
.sp-gev {
  display: flex;
  flex-direction: column;
  gap: 12px;

  &__head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 12px;
  }

  &__why {
    margin: 0;
    font-size: 14px;
    line-height: 1.5;
    color: var(--neutrals-700, #374151);
  }
}
</style>
