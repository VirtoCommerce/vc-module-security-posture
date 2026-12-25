<template>
  <!-- Switching the mode: what the new mode does to people, then the switch (or the request when leaving Protect) -->
  <VcPopup
    :model-value="modelValue"
    :title="target ? t('SECURITY_POSTURE.GUARD.MODE_DIALOG_TITLE', { mode: modeName(target) }) : ''"
    :variant="variant"
    :closable="!busy"
    modal-width="sp-gmode-dialog"
    @update:model-value="emit('update:modelValue', $event)"
  >
    <template #content>
      <div
        v-if="target"
        class="sp-gmode"
      >
        <p class="sp-gmode__what">
          <VcIcon
            :icon="MODE_ICONS[target]"
            size="s"
          />
          <span>{{ t(DESCRIPTIONS[target]) }}</span>
        </p>

        <template v-if="target === 'Protect'">
          <VcBanner
            v-if="!status.operators.length"
            variant="warning"
            icon="lucide-triangle-alert"
          >
            {{ t("SECURITY_POSTURE.GUARD.PROTECT_NO_OPERATORS") }}
          </VcBanner>
          <!-- the people Protect would block, with the way to make them temporary operators first -->
          <GuardImpact
            :status="status"
            :can-give="canGive"
            @update="emit('update:status', $event)"
          />
        </template>

        <template v-if="leavingProtect">
          <p class="sp-gmode__second">
            <VcIcon
              icon="lucide-users"
              size="s"
            />
            {{ t("SECURITY_POSTURE.GUARD.SECOND_PERSON") }}
          </p>
          <VcTextarea
            v-model="comment"
            :label="t('SECURITY_POSTURE.GUARD.COMMENT')"
            :placeholder="t('SECURITY_POSTURE.GUARD.LEAVE_COMMENT_PLACEHOLDER')"
            :disabled="busy"
            required
          />
        </template>
        <p
          v-else
          class="sp-note sp-gmode__now"
        >
          {{ t("SECURITY_POSTURE.GUARD.APPLIES_AT_ONCE") }}
        </p>

        <!-- the server's refusal, e.g. nobody else could approve leaving Protect -->
        <VcBanner
          v-if="error"
          variant="danger"
          icon="lucide-circle-alert"
        >
          {{ error }}
        </VcBanner>
      </div>
    </template>

    <template #footer="{ close }">
      <div
        v-if="target"
        class="sp-gmode__footer"
      >
        <VcButton
          variant="ghost"
          :disabled="busy"
          @click="close"
          >{{ t("SECURITY_POSTURE.GUARD.CANCEL") }}</VcButton
        >
        <VcButton
          :icon="leavingProtect ? 'lucide-send' : MODE_ICONS[target]"
          :variant="target === 'Off' ? 'danger' : 'primary'"
          :loading="busy"
          :disabled="busy || (leavingProtect && !commentText)"
          @click="apply"
          >{{ leavingProtect ? t("SECURITY_POSTURE.GUARD.ASK_SWITCH_TO", { mode: modeName(target) }) : t("SECURITY_POSTURE.GUARD.SWITCH_TO", { mode: modeName(target) }) }}</VcButton
        >
      </div>
    </template>
  </VcPopup>
</template>

<script setup lang="ts">
// The confirmation before Security Guard changes mode. Raising the mode applies to everyone at once; leaving Protect
// goes to a second person with a comment. The server may refuse (for example when nobody else could approve): the
// message stays in the dialog so the person can read it and cancel.
import { VcBanner, VcButton, VcIcon, VcPopup, VcTextarea } from "@vc-shell/framework/ui";
import { computed, ref, watch } from "vue";
import { api, guardModeOf, type GuardMode, type GuardStatus } from "../api";
import { MODE_ICONS, modeName } from "../guard-format";
import { t } from "../i18n";
import GuardImpact from "./GuardImpact.vue";

const props = defineProps<{ modelValue: boolean; target?: GuardMode; status: GuardStatus; canGive: boolean }>();
const emit = defineEmits<{
  (e: "update:modelValue", open: boolean): void;
  /** the status changed inside the dialog (people made temporary operators) */
  (e: "update:status", status: GuardStatus): void;
  /** the switch went through or went for approval: the new status */
  (e: "done", status: GuardStatus): void;
}>();

/** what changes for people in each mode */
const DESCRIPTIONS: Record<GuardMode, string> = {
  Off: "SECURITY_POSTURE.GUARD.MODE_DIALOG_OFF",
  Observe: "SECURITY_POSTURE.GUARD.MODE_DIALOG_OBSERVE",
  Protect: "SECURITY_POSTURE.GUARD.MODE_DIALOG_PROTECT",
};

const comment = ref<string | undefined>("");
const commentText = computed(() => String(comment.value ?? "").trim());
const busy = ref(false);
const error = ref<string>();

const current = computed<GuardMode>(() => guardModeOf(props.status.mode));
/** leaving Protect waits for another person; raising applies at once */
const leavingProtect = computed(() => current.value === "Protect" && !!props.target && props.target !== "Protect");
/** a warning when protection goes down: to Off, or out of Protect */
const variant = computed(() => (props.target === "Off" || leavingProtect.value ? "warning" : "info"));

// every opening starts clean
watch(
  () => props.modelValue,
  (open) => {
    if (open) {
      comment.value = "";
      error.value = undefined;
    }
  },
);

async function apply() {
  const target = props.target;
  if (!target || busy.value || (leavingProtect.value && !commentText.value)) return;
  busy.value = true;
  error.value = undefined;
  try {
    const result = await api.setGuardMode({ mode: target, comment: commentText.value || undefined });
    emit("done", result);
    emit("update:modelValue", false);
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    busy.value = false;
  }
}
</script>

<style lang="scss">
// the popup is rendered outside the blade, so these styles don't rely on the blade's classes
.sp-gmode-dialog {
  width: 100%;
  max-width: 560px;
}

.sp-gmode {
  display: flex;
  flex-direction: column;
  gap: 12px;
  font-size: 13px;
  line-height: 1.5;
  color: var(--fg-1, #404040);

  &__what {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin: 0;
    font-size: 14px;

    .vc-icon {
      flex: none;
      margin-top: 3px;
    }
  }

  &__second {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    font-weight: 600;
    color: var(--color-warning-700, #b5751a);
  }

  &__now {
    font-size: 13px;
  }

  // the GuardImpact block is laid out for a row of the steps list; here it is a block of its own
  .sp-gimpact {
    flex: none;
  }

  &__footer {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 8px;
    width: 100%;
  }
}
</style>
