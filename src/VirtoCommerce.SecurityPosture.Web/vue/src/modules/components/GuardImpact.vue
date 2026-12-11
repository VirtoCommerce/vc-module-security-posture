<template>
  <!-- outside Protect: the people Protect would block, and a picker to make some of them temporary operators first -->
  <div
    v-if="people.length || count > 0"
    class="sp-gimpact"
  >
    <div class="sp-gimpact__text">
      <b v-if="people.length">{{ title }}</b>
      <span>{{ detail }}</span>
    </div>
    <VcButton
      v-if="canGive && pickable.length && !picking"
      variant="outline"
      size="sm"
      icon="lucide-user-plus"
      @click="openPicker"
      >{{ t("SECURITY_POSTURE.GUARD.MAKE_OPERATORS") }}</VcButton
    >

    <fieldset
      v-if="picking"
      class="sp-gimpact__pick"
    >
      <legend>{{ t("SECURITY_POSTURE.GUARD.PICK_TITLE") }}</legend>
      <label class="sp-gimpact__check sp-gimpact__check--all">
        <input
          type="checkbox"
          :checked="allPicked"
          :indeterminate.prop="picked.length > 0 && !allPicked"
          :disabled="busy"
          @change="toggleAll"
        />
        <span>{{ t("SECURITY_POSTURE.GUARD.PICK_ALL") }}</span>
      </label>
      <label
        v-for="p in pickable"
        :key="p.actor"
        class="sp-gimpact__check"
      >
        <input
          type="checkbox"
          :checked="picked.includes(p.actor)"
          :disabled="busy"
          @change="toggle(p.actor)"
        />
        <span>{{ p.actor }}</span>
        <span class="sp-note">{{ t("SECURITY_POSTURE.GUARD.PICK_CHANGES", { count: p.count }) }}</span>
      </label>

      <!-- how long: the same three choices as the temporary operator form; a day by default, enough to switch and check -->
      <div
        class="sp-gimpact__hours"
        role="radiogroup"
        :aria-label="t('SECURITY_POSTURE.GUARD.ACCESS_HOURS')"
      >
        <span class="sp-gimpact__label">{{ t("SECURITY_POSTURE.GUARD.ACCESS_HOURS") }}</span>
        <label
          v-for="h in GUARD_ACCESS_HOURS"
          :key="h"
          class="sp-gimpact__hour"
          :class="{ 'sp-gimpact__hour--on': hours === h }"
        >
          <input
            type="radio"
            :name="`sp-gimpact-hours-${uid}`"
            :value="h"
            :checked="hours === h"
            :disabled="busy"
            @change="hours = h"
          />
          <span>{{ durationLabel(h) }}</span>
        </label>
      </div>

      <VcInput
        v-model="reason"
        :label="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_LABEL')"
        :placeholder="t('SECURITY_POSTURE.GUARD.ACCESS_REASON_PLACEHOLDER')"
        :disabled="busy"
        required
      />

      <p class="sp-note sp-gimpact__warn">{{ t("SECURITY_POSTURE.GUARD.PICK_NOTE") }}</p>
      <div class="sp-gimpact__actions">
        <VcButton
          size="sm"
          :loading="busy"
          :disabled="busy || !picked.length || !reasonText"
          @click="apply"
          >{{ t("SECURITY_POSTURE.GUARD.PICK_APPLY") }}</VcButton
        >
        <VcButton
          variant="outline"
          size="sm"
          :disabled="busy"
          @click="picking = false"
          >{{ t("SECURITY_POSTURE.GUARD.CANCEL") }}</VcButton
        >
      </div>
    </fieldset>

    <p class="sp-note sp-gimpact__hint">{{ t("SECURITY_POSTURE.GUARD.PERMANENT_HINT") }}</p>

    <p
      v-if="outcome"
      class="sp-gimpact__result"
      :class="`sp-gimpact__result--${outcome.tone}`"
      role="status"
    >
      {{ outcome.text }}
    </p>
  </div>
</template>

<script setup lang="ts">
// What Protect would have stopped last week and who made those changes. A security officer can make the people
// temporary operators here (for 1 hour, 4 hours or a day, with a reason) before turning Protect on. Permanent operators
// live in the server configuration, so this block only points there.
import { useUser } from "@vc-shell/framework";
import { VcButton, VcInput } from "@vc-shell/framework/ui";
import { computed, getCurrentInstance, ref } from "vue";
import { api, GUARD_ACCESS_HOURS, type GuardStatus } from "../api";
import { formatDateTime } from "../format";
import { durationLabel, sameUser } from "../guard-format";
import { t } from "../i18n";

const props = defineProps<{ status: GuardStatus; canGive: boolean }>();
const emit = defineEmits<{ (e: "update", status: GuardStatus): void }>();

const NAMES = 5;
/** the radio group name must differ when the block shows twice (the steps list and the mode dialog) */
const uid = getCurrentInstance()?.uid ?? 0;

const { user } = useUser();

const count = computed(() => props.status.wouldStopLastWeek ?? 0);
/** who made the changes Protect would have refused, minus the permanent operators, most changes first */
const people = computed(() =>
  (props.status.wouldStopBy ?? []).filter((x) => !!x.actor && !props.status.operators.some((o) => sameUser(o, x.actor))),
);
/** only Backoffice users can be operators; customers, unknown names, people who already are temporary operators and
 * yourself (that would wait for another person's approval) are left out of the picker */
const pickable = computed(() =>
  people.value.filter(
    (x) =>
      x.canBeOperator &&
      !sameUser(x.actor, user.value?.userName) &&
      !props.status.activeAccess.some((a) => a.users.some((u) => sameUser(u, x.actor))),
  ),
);
const title = computed(() => {
  const names = people.value
    .slice(0, NAMES)
    .map((x) => x.actor)
    .join(", ");
  const rest = people.value.length - NAMES;
  return t("SECURITY_POSTURE.GUARD.WOULD_STOP_TITLE", {
    people: rest > 0 ? `${names} ${t("SECURITY_POSTURE.GUARD.WOULD_STOP_MORE", { count: rest })}` : names,
  });
});
const detail = computed(() =>
  people.value.length
    ? t("SECURITY_POSTURE.GUARD.WOULD_STOP", { count: count.value })
    : t("SECURITY_POSTURE.GUARD.WOULD_STOP_COUNT", { count: count.value }),
);

const picking = ref(false);
const picked = ref<string[]>([]);
const hours = ref<number>(24);
const reason = ref<string | number | Date | null | undefined>("");
const reasonText = computed(() => String(reason.value ?? "").trim());
const busy = ref(false);
const outcome = ref<{ tone: "success" | "info" | "danger"; text: string }>();
const allPicked = computed(() => pickable.value.length > 0 && picked.value.length === pickable.value.length);

function openPicker() {
  picked.value = [];
  hours.value = 24;
  reason.value = "";
  outcome.value = undefined;
  picking.value = true;
}

function toggle(actor: string) {
  picked.value = picked.value.includes(actor) ? picked.value.filter((x) => x !== actor) : [...picked.value, actor];
}

function toggleAll() {
  picked.value = allPicked.value ? [] : pickable.value.map((x) => x.actor);
}

/** a security officer makes other people temporary operators at once */
async function apply() {
  const names = [...picked.value];
  if (!names.length || !reasonText.value || busy.value) return;
  busy.value = true;
  outcome.value = undefined;
  try {
    const result = await api.giveGuardAccess({ users: names, hours: hours.value, reason: reasonText.value });
    picking.value = false;
    outcome.value =
      result.state === "Pending"
        ? { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.number }) }
        : { tone: "success", text: t("SECURITY_POSTURE.GUARD.MADE_OPERATORS", { names: names.join(", "), date: formatDateTime(result.expiresDate) }) };
    // the status now lists them among the temporary operators and drops them from the picker
    emit("update", await api.guardStatus());
  } catch (error) {
    outcome.value = { tone: "danger", text: t("SECURITY_POSTURE.GUARD.LIST_FAILED", { error: (error as Error).message }) };
  } finally {
    busy.value = false;
  }
}
</script>

<style lang="scss">
// what Protect would block, with the way to make those people temporary operators
.sp-gimpact {
  flex: 1 1 100%;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 12px;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--bg-surface, #fff);
  border: 1px dashed var(--color-warning-300, #f0c674);
  font-size: 13px;
  line-height: 1.45;

  &__text {
    flex: 1 1 220px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    overflow-wrap: anywhere;
  }

  &__pick {
    flex: 1 1 100%;
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
    margin: 4px 0 0;
    padding: 8px 0 0;
    border: 0;
    border-top: 1px solid var(--border-subtle, #e5e7eb);

    legend {
      padding: 0;
      margin-bottom: 4px;
      font-weight: 600;
    }
  }

  &__check {
    display: flex;
    align-items: baseline;
    gap: 8px;
    cursor: pointer;

    input {
      flex: none;
      margin: 0;
      transform: translateY(2px);
    }

    &--all {
      padding-bottom: 4px;
      border-bottom: 1px solid var(--border-subtle, #e5e7eb);
    }
  }

  // "How long: (1 hour) (4 hours) (1 day)"
  &__hours {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin-top: 4px;
  }

  &__label {
    font-weight: 600;
    margin-inline-end: 4px;
  }

  &__hour {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 32px;
    padding: 4px 12px;
    border: 1px solid var(--border-default, #ebebeb);
    border-radius: 999px;
    background: var(--bg-surface, #fff);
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

    &:focus-within {
      outline: 2px solid var(--color-primary-500, #319ed4);
      outline-offset: 2px;
    }
  }

  &__warn {
    margin: 2px 0 0;
  }

  &__hint {
    flex: 1 1 100%;
  }

  &__actions {
    display: flex;
    gap: 8px;
  }

  &__result {
    flex: 1 1 100%;
    margin: 0;

    &--success {
      color: var(--color-success-700, #15803d);
    }

    &--info {
      color: var(--color-warning-700, #b5751a);
      font-weight: 600;
    }

    &--danger {
      color: var(--color-danger-700, #b91c1c);
    }
  }
}
</style>
