<template>
  <div
    class="sp-ring"
    :class="`sp-ring--${tone}`"
    :style="{ width: `${size}px`, height: `${size}px` }"
    role="img"
    :aria-label="t('SECURITY_POSTURE.SCORE.ARIA', { score, target })"
  >
    <svg
      :viewBox="`0 0 ${size} ${size}`"
      :width="size"
      :height="size"
    >
      <circle
        class="sp-ring__track"
        :cx="center"
        :cy="center"
        :r="radius"
        fill="none"
        :stroke-width="stroke"
      />
      <circle
        class="sp-ring__value"
        :cx="center"
        :cy="center"
        :r="radius"
        fill="none"
        :stroke-width="stroke"
        stroke-linecap="round"
        :stroke-dasharray="`${dash} ${circumference}`"
        :transform="`rotate(-90 ${center} ${center})`"
      />
      <line
        class="sp-ring__target"
        :x1="targetPoint.x1"
        :y1="targetPoint.y1"
        :x2="targetPoint.x2"
        :y2="targetPoint.y2"
        stroke-width="2"
      />
    </svg>
    <div class="sp-ring__label">
      <span
        class="sp-ring__score"
        :style="{ fontSize: `${Math.round(size * 0.3)}px` }"
        >{{ score }}</span
      >
      <span class="sp-ring__caption">{{ t("SECURITY_POSTURE.SCORE.OF_100") }}</span>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from "vue";
import { scoreTone } from "../format";
import { t } from "../i18n";

const props = withDefaults(defineProps<{ score: number; target?: number; size?: number }>(), { target: 85, size: 132 });

const stroke = computed(() => Math.max(8, Math.round(props.size / 12)));
const center = computed(() => props.size / 2);
const radius = computed(() => props.size / 2 - stroke.value / 2 - 2);
const circumference = computed(() => 2 * Math.PI * radius.value);
const dash = computed(() => (Math.min(Math.max(props.score, 0), 100) / 100) * circumference.value);
const tone = computed(() => scoreTone(props.score, props.target));
const targetPoint = computed(() => {
  const angle = (props.target / 100) * 2 * Math.PI - Math.PI / 2;
  const inner = radius.value - stroke.value / 2 - 2;
  const outer = radius.value + stroke.value / 2 + 2;
  return {
    x1: center.value + inner * Math.cos(angle),
    y1: center.value + inner * Math.sin(angle),
    x2: center.value + outer * Math.cos(angle),
    y2: center.value + outer * Math.sin(angle),
  };
});
</script>

<style lang="scss">
.sp-ring {
  position: relative;
  flex: none;

  &__track {
    stroke: var(--neutrals-200, #e5e7eb);
  }

  &__value {
    transition: stroke-dasharray 0.4s ease;
  }

  &__target {
    stroke: var(--neutrals-500, #6b7280);
  }

  &--good &__value {
    stroke: var(--color-success-500, #449463);
  }

  &--warn &__value {
    stroke: var(--color-warning-500, #f0ad4e);
  }

  &--bad &__value {
    stroke: var(--color-danger-500, #ff4a4a);
  }

  &__label {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
  }

  &__score {
    font-weight: 600;
    line-height: 1;
    color: var(--neutrals-900, #111827);
    font-variant-numeric: tabular-nums;
  }

  &__caption {
    font-size: 11px;
    line-height: 1.2;
    color: var(--neutrals-500, #6b7280);
    margin-top: 2px;
  }

  @media (prefers-reduced-motion: reduce) {
    &__value {
      transition: none;
    }
  }
}
</style>
