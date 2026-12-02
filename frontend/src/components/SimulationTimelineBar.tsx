/**
 * VIEW-SIM-11..13 (INFRA-171): Simulation Timeline Player & Two-Moment Diff Scrubber.
 *
 * Strictly presentation-only:
 * - Scrubbing, Play/Pause, and speed (0.5x..4x) NEVER alter simulation outputs or model state
 * - Respects prefers-reduced-motion (discrete step playback without SVG motion)
 */
import { memo, useEffect, useMemo } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  GitCompare,
  Pause,
  Play,
  SkipBack,
  SkipForward,
  X,
} from 'lucide-react';
import type { SimulationTimelineIndex, TimelinePlaybackSpeed } from '../utils/simulationTimeline';
import { getTimelineSnapshotAtStep } from '../utils/simulationTimeline';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';

interface SimulationTimelineBarProps {
  timelineIndex: SimulationTimelineIndex | null;
}

const SPEEDS: TimelinePlaybackSpeed[] = [0.5, 1, 2, 4];

export const SimulationTimelineBar = memo(function SimulationTimelineBar({
  timelineIndex,
}: SimulationTimelineBarProps) {
  const tl = useWorkspaceStore((s) => s.view.simTimeline);
  const reducedMotion = useWorkspaceStore((s) => s.view.overlayReducedMotion);

  const maxStep = timelineIndex?.maxStep ?? 0;
  const effectiveStep = tl.currentStep === null ? maxStep : Math.max(0, Math.min(maxStep, tl.currentStep));

  // Stop playback on unmount (e.g. tab switch) so playback never resumes unexpectedly on return
  useEffect(() => {
    return () => {
      if (workspaceStore.getState().view.simTimeline.playing) {
        workspaceStore.setSimTimelinePlaying(false);
      }
    };
  }, []);

  // Stop auto-playback when prefers-reduced-motion is enabled (discrete manual stepping stays active)
  useEffect(() => {
    if (reducedMotion && tl.playing) {
      workspaceStore.setSimTimelinePlaying(false);
    }
  }, [reducedMotion, tl.playing]);

  useEffect(() => {
    if (!tl.playing || reducedMotion || !timelineIndex || maxStep <= 0) return;
    const intervalMs = Math.max(250, Math.round(1400 / tl.speed));
    const timer = window.setInterval(() => {
      const cur = workspaceStore.getState().view.simTimeline;
      const curStep = cur.currentStep === null ? maxStep : cur.currentStep;
      if (curStep >= maxStep) {
        workspaceStore.setSimTimelinePlaying(false);
      } else {
        workspaceStore.setSimTimelineStep(curStep + 1);
      }
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [tl.playing, tl.speed, reducedMotion, timelineIndex, maxStep]);

  const snap = useMemo(
    () => (timelineIndex && maxStep > 0 ? getTimelineSnapshotAtStep(timelineIndex, effectiveStep) : null),
    [timelineIndex, maxStep, effectiveStep]
  );

  if (!timelineIndex || maxStep <= 0 || !snap) {
    return null;
  }

  const targetComp = snap.activeStep
    ? timelineIndex.simOutput.components[snap.activeStep.target_id]
    : null;

  const handleTogglePlay = () => {
    if (reducedMotion) return;
    if (tl.playing) {
      workspaceStore.setSimTimelinePlaying(false);
      return;
    }
    if (effectiveStep >= maxStep) {
      workspaceStore.setSimTimelineStep(0);
    }
    workspaceStore.setSimTimelinePlaying(true);
  };

  return (
    <div className="sim-timeline-bar" data-testid="sim-timeline-bar" aria-label="Os czasu symulacji">
      <div className="sim-timeline-controls">
        <button
          type="button"
          className="icon-btn"
          data-testid="timeline-start-btn"
          title="Skocz do stanu poczatkowego (krok 0)"
          onClick={() => {
            workspaceStore.setSimTimelinePlaying(false);
            workspaceStore.setSimTimelineStep(0);
          }}
        >
          <SkipBack size={13} />
        </button>
        <button
          type="button"
          className="icon-btn"
          data-testid="timeline-prev-btn"
          disabled={effectiveStep <= 0}
          title="Poprzednie zdarzenie (t-1)"
          onClick={() => {
            workspaceStore.setSimTimelinePlaying(false);
            workspaceStore.setSimTimelineStep(Math.max(0, effectiveStep - 1));
          }}
        >
          <ChevronLeft size={13} />
        </button>
        <button
          type="button"
          className={`btn-xs${tl.playing ? ' btn-active' : ''}`}
          data-testid="timeline-play-btn"
          disabled={reducedMotion}
          title={
            reducedMotion
              ? 'Autoodtwarzanie wylaczone przy prefers-reduced-motion (uzyj krokow lub suwaka)'
              : tl.playing
                ? 'Pauza'
                : 'Odtworz kroki symulacji'
          }
          onClick={handleTogglePlay}
        >
          {tl.playing ? <Pause size={12} /> : <Play size={12} />}
          <span>{tl.playing ? 'Pauza' : 'Play'}</span>
        </button>
        <button
          type="button"
          className="icon-btn"
          data-testid="timeline-next-btn"
          disabled={effectiveStep >= maxStep}
          title="Nastepne zdarzenie (t+1)"
          onClick={() => {
            workspaceStore.setSimTimelinePlaying(false);
            workspaceStore.setSimTimelineStep(Math.min(maxStep, effectiveStep + 1));
          }}
        >
          <ChevronRight size={13} />
        </button>
        <button
          type="button"
          className="icon-btn"
          data-testid="timeline-end-btn"
          title="Skocz do stanu koncowego"
          onClick={() => {
            workspaceStore.setSimTimelinePlaying(false);
            workspaceStore.setSimTimelineStep(maxStep);
          }}
        >
          <SkipForward size={13} />
        </button>
      </div>

      <div className="sim-timeline-scrub-wrap">
        <input
          type="range"
          min={0}
          max={maxStep}
          step={1}
          value={effectiveStep}
          data-testid="timeline-scrubber"
          aria-label="Krok osi czasu symulacji"
          onChange={(e) => {
            workspaceStore.setSimTimelinePlaying(false);
            workspaceStore.setSimTimelineStep(Number(e.target.value));
          }}
        />
        <div className="sim-timeline-caption" data-testid="timeline-step-caption">
          <strong>
            Krok {effectiveStep}/{maxStep}
          </strong>
          {snap.activeStep ? (
            <span>
              {targetComp?.name ?? snap.activeStep.target_id}: {snap.activeStep.transition_rule} ({snap.activeStep.outcome})
            </span>
          ) : (
            <span>Stan poczatkowy (przed propagacja)</span>
          )}
        </div>
      </div>

      <div className="sim-timeline-meta">
        <select
          className="sim-timeline-speed"
          aria-label="Predkosc odtwarzania osi czasu"
          data-testid="timeline-speed-select"
          value={tl.speed}
          onChange={(e) =>
            workspaceStore.setSimTimelineSpeed(Number(e.target.value) as TimelinePlaybackSpeed)
          }
        >
          {SPEEDS.map((sp) => (
            <option key={sp} value={sp}>
              {sp}x
            </option>
          ))}
        </select>

        {tl.compareStep === null ? (
          <button
            type="button"
            className="btn-xs"
            data-testid="timeline-pin-compare-btn"
            title="Przypnij biezacy krok t1, aby porownac z innym momentem t2"
            onClick={() => workspaceStore.setSimTimelineCompareStep(effectiveStep)}
          >
            <GitCompare size={11} /> Porownaj z t={effectiveStep}
          </button>
        ) : (
          <button
            type="button"
            className="btn-xs btn-active"
            data-testid="timeline-clear-compare-btn"
            title="Zakoncz porownywanie dwoch momentow"
            onClick={() => workspaceStore.setSimTimelineCompareStep(null)}
          >
            <X size={11} /> t={tl.compareStep} vs t={effectiveStep}
          </button>
        )}
      </div>
    </div>
  );
});
