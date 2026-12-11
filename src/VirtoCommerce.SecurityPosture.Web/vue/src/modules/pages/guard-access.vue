<template>
  <VcBlade
    :title="canGive ? t('SECURITY_POSTURE.GUARD.GIVE_ACCESS') : t('SECURITY_POSTURE.GUARD.ASK_ACCESS')"
    :toolbar-items="toolbar"
    :loading="loading"
    width="40%"
  >
    <VcContainer>
      <div class="sp-page sp-guard">
        <VcBanner
          v-if="status && !status.operators.length"
          variant="warning"
          icon="lucide-triangle-alert"
        >
          {{ t("SECURITY_POSTURE.GUARD.ACCESS_NO_OPERATORS") }}
        </VcBanner>

        <section
          v-if="status && status.operators.length"
          class="sp-panel sp-ga"
        >
          <p class="sp-note">{{ canGive ? t("SECURITY_POSTURE.GUARD.ACCESS_FORM_NOTE") : t("SECURITY_POSTURE.GUARD.ACCESS_FORM_NOTE_SELF") }}</p>

          <!-- Who -->
          <fieldset class="sp-ga__group">
            <legend>{{ t("SECURITY_POSTURE.GUARD.ACCESS_WHO") }}</legend>
            <label
              v-for="name in status.operators"
              :key="name"
              class="sp-ga__check"
            >
              <input
                type="checkbox"
                :checked="users.includes(name)"
                :disabled="!!busy || !canPick(name)"
                @change="toggleUser(name)"
              />
              <span>{{ name }}<template v-if="sameUser(name, me)"> ({{ t("SECURITY_POSTURE.GUARD.YOU") }})</template></span>
            </label>
          </fieldset>

          <!-- How long: three choices; emergency access lasts an hour -->
          <fieldset class="sp-ga__group">
            <legend>{{ t("SECURITY_POSTURE.GUARD.ACCESS_HOURS") }}</legend>
            <div
              class="sp-ga__durations"
              role="radiogroup"
              :aria-label="t('SECURITY_POSTURE.GUARD.ACCESS_HOURS')"
            >
              <label
                v-for="h in GUARD_ACCESS_HOURS"
                :key="h"
                class="sp-ga__duration"
                :class="{ 'sp-ga__duration--on': hoursValue === h, 'sp-ga__duration--off': !!busy || (emergency && h !== 1) }"
              >
                <input
                  type="radio"
                  name="sp-ga-hours"
                  :value="h"
                  :checked="hoursValue === h"
                  :disabled="!!busy || (emergency && h !== 1)"
                  @change="pickHours(h)"
                />
                <span>{{ durationLabel(h) }}</span>
              </label>
            </div>
            <span
              v-if="emergency"
              class="sp-note"
              >{{ t("SECURITY_POSTURE.GUARD.ACCESS_HOURS_EMERGENCY") }}</span
            >
          </fieldset>

          <!-- Why -->
          <VcInput
            v-model="reason"
            :label="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_LABEL')"
            :placeholder="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_PLACEHOLDER')"
            :disabled="!!busy"
            required
          />

          <!-- Emergency: one tick; it makes the access yours alone, for an hour, at once -->
          <label
            v-if="isOperator"
            class="sp-ga__check sp-ga__emergency"
          >
            <input
              v-model="emergency"
              type="checkbox"
              :disabled="!!busy"
              @change="onEmergency"
            />
            <span class="sp-ga__choice">
              <b>{{ t("SECURITY_POSTURE.GUARD.EMERGENCY_ACCESS") }}</b>
              <span class="sp-note">{{ t("SECURITY_POSTURE.GUARD.EMERGENCY_ACCESS_HINT") }}</span>
            </span>
          </label>

          <p
            v-if="waitsForApproval"
            class="sp-gp__second"
          >
            <VcIcon
              icon="lucide-users"
              size="s"
            />
            {{ t("SECURITY_POSTURE.GUARD.ACCESS_SELF_WAITS") }}
          </p>
          <p
            v-else-if="users.length"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.GUARD.ACCESS_AT_ONCE", { date: endPreview }) }}
          </p>

          <VcBanner
            v-if="outcome"
            :variant="outcome.tone"
            :icon="outcome.tone === 'danger' ? 'lucide-circle-alert' : outcome.tone === 'info' ? 'lucide-hourglass' : 'lucide-circle-check'"
          >
            {{ outcome.text }}
            <button
              v-if="outcome.approvals"
              type="button"
              class="sp-link"
              @click="openApprovals"
            >
              {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
            </button>
          </VcBanner>

          <div class="sp-actions">
            <VcButton
              :variant="emergency ? 'danger' : 'primary'"
              :icon="waitsForApproval ? 'lucide-send' : 'lucide-key-round'"
              :loading="busy"
              :disabled="busy || !valid"
              @click="submit"
              >{{ submitLabel }}</VcButton
            >
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Give access: who, how long (1 hour, 4 hours or a day) and why. Access covers every risky change. A security officer
// gives it to other operators at once; an operator asks for themself (another person approves) or ticks emergency
// access: for themself alone, for an hour, at once.
import { notification, useBlade, usePermissions, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcInput } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, GUARD_ACCESS_HOURS, type GuardStatus } from "../api";
import { formatDateTime } from "../format";
import { sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-access", name: "SecurityPostureGuardAccess", permissions: ["security-posture:read"] });

const { openBlade, callParent } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();

const status = ref<GuardStatus>();
const loading = ref(false);
const busy = ref(false);

/** a security officer gives access to other people at once */
const canGive = computed(() => hasAccess("security-posture:manage") || hasAccess("security-posture:approve"));
const me = computed(() => user.value?.userName);
const isOperator = computed(() => !!status.value?.operators.some((o) => sameUser(o, me.value)));

const users = ref<string[]>([]);
const hours = ref<number>(GUARD_ACCESS_HOURS[0]);
const reason = ref<string | number | Date | null | undefined>("");
const emergency = ref(false);
const outcome = ref<{ tone: "success" | "info" | "danger"; text: string; approvals?: boolean }>();

async function load() {
  loading.value = true;
  try {
    status.value = await api.guardStatus();
    // someone who can't give access to others asks for themself
    if (!users.value.length && !canGive.value && isOperator.value) users.value = [myName()];
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.GUARD.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

/** the operator name as the list spells it */
const myName = () => status.value?.operators.find((o) => sameUser(o, me.value)) ?? me.value ?? "";

/** emergency access is for yourself alone; without the right to give access, only yourself either */
const canPick = (name: string) => (emergency.value || !canGive.value ? sameUser(name, me.value) : true);

function toggleUser(name: string) {
  users.value = users.value.includes(name) ? users.value.filter((x) => x !== name) : [...users.value, name];
  outcome.value = undefined;
}

function pickHours(value: number) {
  hours.value = value;
  outcome.value = undefined;
}

/** "1 hour", "4 hours", "1 day" */
const durationLabel = (h: number) =>
  h === 24 ? t("SECURITY_POSTURE.GUARD.DURATION_DAY") : h === 1 ? t("SECURITY_POSTURE.GUARD.DURATION_HOUR") : t("SECURITY_POSTURE.GUARD.DURATION_HOURS", { hours: h });

function onEmergency() {
  outcome.value = undefined;
  if (emergency.value) {
    users.value = [myName()];
    hours.value = 1;
  }
}

const hoursValue = computed(() => (emergency.value ? 1 : hours.value));
const reasonText = computed(() => String(reason.value ?? "").trim());
const valid = computed(() => users.value.length > 0 && !!reasonText.value);
/** access that includes yourself waits for another person, unless it is emergency access */
const waitsForApproval = computed(() => !emergency.value && users.value.some((u) => sameUser(u, me.value)));
const endPreview = computed(() => formatDateTime(new Date(Date.now() + hoursValue.value * 3_600_000).toISOString()));
const submitLabel = computed(() => {
  if (emergency.value) return t("SECURITY_POSTURE.GUARD.OPEN_EMERGENCY_ACCESS");
  return waitsForApproval.value ? t("SECURITY_POSTURE.GUARD.ASK_ACCESS") : t("SECURITY_POSTURE.GUARD.GIVE_ACCESS");
});

async function submit() {
  if (!valid.value || busy.value) return;
  busy.value = true;
  outcome.value = undefined;
  try {
    const result = await api.giveGuardAccess({
      users: users.value,
      hours: hoursValue.value,
      reason: reasonText.value,
      emergency: emergency.value || undefined,
    });
    if (result.state === "Pending") {
      outcome.value = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.number }), approvals: true };
    } else {
      outcome.value = { tone: "success", text: t("SECURITY_POSTURE.GUARD.ACCESS_GIVEN", { number: result.number, date: formatDateTime(result.expiresDate) }) };
    }
    reason.value = "";
    emergency.value = false;
    void callParent("reload").catch(() => undefined);
  } catch (error) {
    outcome.value = { tone: "danger", text: (error as Error).message };
  } finally {
    busy.value = false;
  }
}

function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
// the access form: who, how long and why; emergency is one tick
.sp-ga {
  &__group {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;

    legend {
      margin-bottom: 4px;
      padding: 0;
      font-size: 13px;
      font-weight: 700;
      color: var(--fg-strong, #171717);
    }
  }

  &__check {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-height: 28px;
    font-size: 13px;
    color: var(--fg-1, #404040);
    cursor: pointer;

    input {
      margin-top: 3px;
      flex: none;
    }
  }

  &__choice {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  &__durations {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  &__duration {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 36px;
    padding: 6px 14px;
    border: 1px solid var(--border-default, #ebebeb);
    border-radius: 999px;
    background: var(--bg-surface, #fff);
    color: var(--fg-1, #404040);
    font-size: 13px;
    cursor: pointer;

    input {
      margin: 0;
    }

    &--on {
      border-color: var(--color-primary-500, #319ed4);
      box-shadow: 0 0 0 1px var(--color-primary-500, #319ed4);
      background: var(--color-primary-50, #eef7fc);
      font-weight: 600;
    }

    &--off {
      cursor: default;
      opacity: 0.55;
    }

    &:focus-within {
      outline: 2px solid var(--color-primary-500, #319ed4);
      outline-offset: 2px;
    }
  }

  &__emergency {
    padding: 8px 10px;
    border: 1px solid var(--color-danger-200, #f9c4c4);
    border-radius: 8px;
    background: var(--color-danger-50, #fff1f1);
  }
}
</style>
