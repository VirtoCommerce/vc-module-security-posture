<template>
  <!-- an empty list: what is empty, why, and the one step that helps -->
  <div
    class="sp-empty-state"
    role="status"
  >
    <span
      class="sp-empty-state__icon"
      aria-hidden="true"
    >
      <VcIcon
        :icon="icon"
        size="l"
      />
    </span>
    <p class="sp-empty-state__title">{{ title }}</p>
    <p
      v-if="text"
      class="sp-empty-state__text"
    >
      {{ text }}
    </p>
    <VcButton
      v-if="actionLabel"
      variant="outline"
      size="sm"
      :icon="actionIcon"
      @click="emit('action')"
      >{{ actionLabel }}</VcButton
    >
  </div>
</template>

<script setup lang="ts">
import { VcButton, VcIcon } from "@vc-shell/framework/ui";

withDefaults(defineProps<{ icon?: string; title: string; text?: string; actionLabel?: string; actionIcon?: string }>(), {
  icon: "lucide-inbox",
  text: undefined,
  actionLabel: undefined,
  actionIcon: undefined,
});
const emit = defineEmits<{ (e: "action"): void }>();
</script>

<style lang="scss">
.sp-empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 32px 16px;
  border: 1px dashed var(--neutrals-200, #e5e7eb);
  border-radius: 8px;
  text-align: center;

  p {
    margin: 0;
  }

  &__icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 40px;
    height: 40px;
    margin-bottom: 4px;
    border-radius: 50%;
    background: var(--neutrals-100, #f3f4f6);
    color: var(--neutrals-500, #6b7280);
  }

  &__title {
    font-size: 14px;
    font-weight: 600;
    color: var(--neutrals-900, #111827);
  }

  &__text {
    max-width: 420px;
    font-size: 13px;
    line-height: 1.45;
    color: var(--neutrals-600, #4b5563);
  }

  .vc-button {
    margin-top: 6px;
  }
}
</style>
