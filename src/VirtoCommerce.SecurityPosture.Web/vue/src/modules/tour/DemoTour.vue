<template>
  <div
    v-if="tour.active"
    class="sp-tour"
    data-sp-ignore
  >
    <div
      class="sp-tour__dim"
      :class="{ 'sp-tour__dim--full': !spot }"
    />
    <div
      v-if="spot"
      class="sp-tour__spot"
      :style="spot"
    />
    <section
      ref="card"
      class="sp-tour__card"
      :class="{ 'sp-tour__card--sheet': sheet, 'sp-tour__card--top': sheetOnTop }"
      :style="cardStyle"
      role="dialog"
      aria-live="polite"
      :aria-label="t('SECURITY_POSTURE.TOUR.ARIA_LABEL', { n: tour.index + 1, total: STEPS.length })"
    >
      <header class="sp-tour__head">
        <span class="sp-tour__count">{{ tour.index + 1 }} / {{ STEPS.length }}</span>
        <button
          type="button"
          class="sp-tour__close"
          :aria-label="t('SECURITY_POSTURE.TOUR.CLOSE')"
          @click="stopTour"
        >
          ×
        </button>
      </header>
      <h3 class="sp-tour__title">{{ stepTitle(step) }}</h3>
      <p class="sp-tour__text">{{ stepText(step) }}</p>
      <div
        class="sp-tour__bar"
        aria-hidden="true"
      >
        <span
          v-for="(_, i) in STEPS"
          :key="i"
          :class="{ done: i < tour.index, now: i === tour.index }"
          @click="showStep(i)"
        />
      </div>
      <footer class="sp-tour__foot">
        <button
          type="button"
          class="sp-tour__btn"
          :disabled="tour.index === 0"
          @click="back"
        >
          {{ t("SECURITY_POSTURE.TOUR.BACK") }}
        </button>
        <button
          type="button"
          class="sp-tour__btn"
          :aria-pressed="tour.playing"
          @click="tour.playing = !tour.playing"
        >
          {{ tour.playing ? t("SECURITY_POSTURE.TOUR.PAUSE") : t("SECURITY_POSTURE.TOUR.AUTOPLAY") }}
        </button>
        <button
          type="button"
          class="sp-tour__btn sp-tour__btn--primary"
          @click="next"
        >
          {{ tour.index === STEPS.length - 1 ? t("SECURITY_POSTURE.TOUR.FINISH") : t("SECURITY_POSTURE.TOUR.NEXT") }}
        </button>
      </footer>
      <p
        v-if="!sheet"
        class="sp-tour__keys"
      >
        {{ t("SECURITY_POSTURE.TOUR.KEYS_HINT") }}
      </p>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { t } from "../i18n";
import { STEPS, back, findAnchor, next, readingMs, showStep, stepText, stepTitle, stopTour, tour } from "./tour";

const card = ref<HTMLElement>();
const viewport = ref({ w: window.innerWidth, h: window.innerHeight });
const cardSize = ref({ w: 380, h: 240 });
const step = computed(() => STEPS[tour.index]);
const sheet = computed(() => viewport.value.w < 640);
const PAD = 8;
const GAP = 14;

// follow the anchor every frame: blades animate, lists load and the page scrolls
let frame = 0;
function stepAnchor() {
  const el = findAnchor(step.value.target);
  if (el || !step.value.fallback) return el;
  return findAnchor(step.value.fallback);
}
function track() {
  if (tour.active) {
    const el = tour.searching ? undefined : stepAnchor();
    const r = el?.getBoundingClientRect();
    const old = tour.rect;
    if (!r) tour.rect = undefined;
    else if (!old || Math.abs(old.x - r.x) + Math.abs(old.y - r.y) + Math.abs(old.width - r.width) + Math.abs(old.height - r.height) > 0.5) tour.rect = r;
    if (card.value) cardSize.value = { w: card.value.offsetWidth, h: card.value.offsetHeight };
  }
  frame = requestAnimationFrame(track);
}

// on a phone the sheet moves to the top when the anchor sits at the end of the page and can't scroll above it
const sheetOnTop = computed(() => {
  const r = tour.rect;
  const h = cardSize.value.h + GAP + PAD;
  return sheet.value && !!r && r.top > viewport.value.h - h && r.top > h;
});

// where the spotlight has to end to leave room for the caption
function captionLimit(top: number) {
  if (sheetOnTop.value) return viewport.value.h;
  if (sheet.value) return viewport.value.h - cardSize.value.h - GAP;
  return Math.max(top + 120, viewport.value.h - cardSize.value.h - 2 * GAP - PAD);
}

// the visible part of the anchor, so a tall list doesn't push the spotlight off screen
const visible = computed(() => {
  const r = tour.rect;
  if (!r) return undefined;
  const top = Math.max(r.top, sheetOnTop.value ? cardSize.value.h + GAP + 2 * PAD : 4);
  // leave room for the caption: under the sheet on a phone, below the spotlight on a desktop
  const bottomLimit = captionLimit(top);
  const bottom = Math.min(r.bottom, bottomLimit - 4);
  if (bottom - top < 24) return { left: r.left, top, width: r.width, height: Math.max(24, r.height) };
  return { left: r.left, top, width: r.width, height: bottom - top };
});

const spot = computed(() => {
  const v = visible.value;
  if (!v) return undefined;
  return { left: `${v.left - PAD}px`, top: `${v.top - PAD}px`, width: `${v.width + 2 * PAD}px`, height: `${v.height + 2 * PAD}px` };
});

const cardStyle = computed(() => {
  if (sheet.value) return {};
  const v = visible.value;
  const { w, h } = cardSize.value;
  const vw = viewport.value.w;
  const vh = viewport.value.h;
  if (!v) return { left: `${(vw - w) / 2}px`, top: `${(vh - h) / 2}px` };
  const clampX = (x: number) => Math.max(12, Math.min(x, vw - w - 12));
  const clampY = (y: number) => Math.max(12, Math.min(y, vh - h - 12));
  const below = v.top + v.height + PAD + GAP;
  const above = v.top - PAD - GAP - h;
  const right = v.left + v.width + PAD + GAP;
  const left = v.left - PAD - GAP - w;
  if (below + h <= vh - 12) return { left: `${clampX(v.left)}px`, top: `${below}px` };
  if (above >= 12) return { left: `${clampX(v.left)}px`, top: `${above}px` };
  if (right + w <= vw - 12) return { left: `${right}px`, top: `${clampY(v.top)}px` };
  if (left >= 12) return { left: `${left}px`, top: `${clampY(v.top)}px` };
  return { left: `${clampX(v.left + v.width - w)}px`, top: `${vh - h - 12}px` };
});

// autoplay: wait for the step to be found, then for its reading time
let timer: ReturnType<typeof setTimeout> | undefined;
watch(
  () => [tour.active, tour.playing, tour.index, tour.searching] as const,
  ([active, playing, , searching]) => {
    clearTimeout(timer);
    if (active && playing && !searching) timer = setTimeout(next, readingMs(step.value));
  },
);

function onKey(e: KeyboardEvent) {
  if (!tour.active) return;
  const typing = (e.target as HTMLElement)?.closest?.("input, textarea, [contenteditable]");
  if (typing) return;
  if (e.key === "Escape") stopTour();
  else if (e.key === "ArrowRight") next();
  else if (e.key === "ArrowLeft") back();
  else if (e.key === " ") tour.playing = !tour.playing;
  else return;
  e.preventDefault();
}
const onResize = () => (viewport.value = { w: window.innerWidth, h: window.innerHeight });

onMounted(() => {
  frame = requestAnimationFrame(track);
  window.addEventListener("keydown", onKey);
  window.addEventListener("resize", onResize);
});
onBeforeUnmount(() => {
  cancelAnimationFrame(frame);
  clearTimeout(timer);
  window.removeEventListener("keydown", onKey);
  window.removeEventListener("resize", onResize);
});
</script>

<style lang="scss">
// Not scoped: the tour lives in its own root on <body>, outside the blades.
.sp-tour {
  --sp-tour-accent: var(--color-primary-500, #2f6fed);
  --sp-tour-surface: var(--bg-surface, #fff);
  --sp-tour-fg: var(--fg-1, #1f2937);
  --sp-tour-fg-2: var(--fg-2, #4b5563);
  --sp-tour-border: var(--border-default, #e5e7eb);
  position: fixed;
  inset: 0;
  z-index: 10000;
  pointer-events: none;
  font-family: inherit;

  // the presenter can still click through the dim layer into the app
  &__dim--full {
    position: fixed;
    inset: 0;
    background: rgba(15, 23, 42, 0.35);
  }

  &__spot {
    position: fixed;
    border-radius: 12px;
    box-shadow:
      0 0 0 2px var(--sp-tour-accent),
      0 0 0 9999px rgba(15, 23, 42, 0.42);
    transition:
      left 0.35s ease,
      top 0.35s ease,
      width 0.35s ease,
      height 0.35s ease;
  }

  &__card {
    position: fixed;
    width: min(380px, calc(100vw - 24px));
    padding: 16px 18px 12px;
    border: 1px solid var(--sp-tour-border);
    border-radius: 14px;
    background: var(--sp-tour-surface);
    color: var(--sp-tour-fg);
    box-shadow: 0 18px 48px rgba(15, 23, 42, 0.28);
    pointer-events: auto;
    transition:
      left 0.35s ease,
      top 0.35s ease;

    &--sheet {
      left: 8px;
      right: 8px;
      bottom: calc(8px + env(safe-area-inset-bottom));
      width: auto;
      border-radius: 16px;
      transition: none;
    }

    &--top {
      top: calc(8px + env(safe-area-inset-top));
      bottom: auto;
    }
  }

  &__head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  &__count {
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.04em;
    color: var(--sp-tour-accent);
  }

  // two classes: the Admin Shell's `[dir] button` reset outranks a single class
  & &__close {
    width: 32px;
    height: 32px;
    margin: -6px -8px 0 0;
    border: 0;
    border-radius: 8px;
    background: transparent;
    color: var(--sp-tour-fg-2);
    font-size: 22px;
    line-height: 1;
    cursor: pointer;

    &:hover {
      background: rgba(127, 127, 127, 0.12);
    }
  }

  &__title {
    margin: 2px 0 6px;
    font-size: 17px;
    font-weight: 600;
    line-height: 1.3;
  }

  &__text {
    margin: 0;
    font-size: 14px;
    line-height: 1.5;
    color: var(--sp-tour-fg-2);
  }

  &__bar {
    display: flex;
    gap: 3px;
    margin: 14px 0 12px;

    span {
      flex: 1;
      height: 4px;
      border-radius: 2px;
      background: var(--sp-tour-border);
      cursor: pointer;

      &.done {
        background: color-mix(in srgb, var(--sp-tour-accent) 45%, transparent);
      }

      &.now {
        background: var(--sp-tour-accent);
      }
    }
  }

  &__foot {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }

  & &__btn {
    min-height: 36px;
    padding: 0 14px;
    border: 1px solid var(--sp-tour-border);
    border-radius: 8px;
    background: transparent;
    color: var(--sp-tour-fg);
    font: inherit;
    font-size: 14px;
    cursor: pointer;

    &:disabled {
      opacity: 0.45;
      cursor: default;
    }

    &--primary {
      border-color: var(--sp-tour-accent);
      background: var(--sp-tour-accent);
      color: var(--fg-on-primary, #fff);
    }
  }

  &__card--sheet &__btn {
    flex: 1;
    min-height: 44px;
  }

  &__keys {
    margin: 8px 0 0;
    font-size: 12px;
    color: var(--sp-tour-fg-2);
    text-align: right;
    opacity: 0.8;
  }
}
</style>
