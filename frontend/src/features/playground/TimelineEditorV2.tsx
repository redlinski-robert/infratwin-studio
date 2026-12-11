/**
 * Multi-Track Timeline Editor V2 (Sections 15, 16, 17).
 *
 * Strictly separated from User Edit History:
 * - Describes WHAT happens during simulation and WHEN (tracks, clips, point markers, keyframes).
 * - Supports dragging clips to reposition (snap-to-grid), resizing clip duration, multi-select,
 *   duplicate, delete, track Mute/Solo, point event markers, keyframe animation, loop region,
 *   Step Backward / Step Forward, Play / Pause / Stop / Reset, speed, and checkpoint scrubbing.
 * - Optional Local Property Modifier Stack section when explicit mathematical composition order matters.
 */
import { useMemo, useRef, useState } from 'react';
import {
  Copy,
  Flag,
  Layers,
  Pause,
  Play,
  Plus,
  Repeat,
  RotateCcw,
  SkipBack,
  SkipForward,
  Square,
  Trash2,
} from 'lucide-react';
import type {
  ConflictCompositionOp,
  LocalPropertyModifier,
  SimulationCheckpointV2,
  TimelineClip,
  TimelineMarker,
  TimelineSpec,
  TimelineTrack,
} from './typesV2';

export interface TimelineEditorV2Props {
  timeline: TimelineSpec;
  currentTick: number;
  maxTick: number;
  playing: boolean;
  speed: number;
  checkpoints: SimulationCheckpointV2[];
  modelComponents?: { id: string; name: string }[];
  expanded?: boolean;
  onSeekTick: (tick: number) => void;
  onTogglePlay: () => void;
  onStop: () => void;
  onReset: () => void;
  onStepBackward: () => void;
  onStepForward: () => void;
  onSpeedChange: (speed: number) => void;
  onChangeTimeline: (next: TimelineSpec, label: string) => void;
}

export function TimelineEditorV2({
  timeline,
  currentTick,
  maxTick,
  playing,
  speed,
  checkpoints,
  modelComponents = [],
  expanded = false,
  onSeekTick,
  onTogglePlay,
  onStop,
  onReset,
  onStepBackward,
  onStepForward,
  onSpeedChange,
  onChangeTimeline,
}: TimelineEditorV2Props) {
  const [selectedClipIds, setSelectedClipIds] = useState<string[]>([]);
  const [selectedMarkerId, setSelectedMarkerId] = useState<string | null>(null);
  const [dragState, setDragState] = useState<{
    clipId: string;
    mode: 'move' | 'resize';
    startX: number;
    origStart: number;
    origDuration: number;
    curStart: number;
    curDuration: number;
  } | null>(null);
  const laneRef = useRef<HTMLDivElement | null>(null);

  const defaultPrimaryTargetId = modelComponents[0]?.id ?? 'app_1';
  const defaultSecondaryTargetId = modelComponents[1]?.id ?? defaultPrimaryTargetId;

  const duration = Math.max(10, timeline.duration_sec || maxTick || 120);
  const snap = (t: number) => {
    const s = Math.max(0.5, timeline.snap_sec || 1);
    return Math.round(t / s) * s;
  };

  const selectedClip = useMemo(
    () => (selectedClipIds.length === 1 ? timeline.clips.find((c) => c.id === selectedClipIds[0]) ?? null : null),
    [timeline.clips, selectedClipIds]
  );

  const selectedMarker = useMemo(
    () => (selectedMarkerId ? timeline.markers.find((m) => m.id === selectedMarkerId) ?? null : null),
    [timeline.markers, selectedMarkerId]
  );

  const handleLanePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragState || !laneRef.current || !Number.isFinite(e.clientX) || !Number.isFinite(dragState.startX)) return;
    const width = Math.max(120, laneRef.current.getBoundingClientRect().width);
    const dt = ((e.clientX - dragState.startX) / width) * duration;
    if (dragState.mode === 'move') {
      const nextStart = Math.max(0, Math.min(duration - dragState.origDuration, snap(dragState.origStart + dt)));
      if (nextStart !== dragState.curStart) {
        setDragState((prev) => (prev ? { ...prev, curStart: nextStart } : null));
      }
      return;
    }
    const nextDur = Math.max(2, Math.min(duration - dragState.origStart, snap(dragState.origDuration + dt)));
    if (nextDur !== dragState.curDuration) {
      setDragState((prev) => (prev ? { ...prev, curDuration: nextDur } : null));
    }
  };

  const commitDrag = () => {
    if (!dragState) return;
    const changed = dragState.curStart !== dragState.origStart || dragState.curDuration !== dragState.origDuration;
    const finished = dragState;
    setDragState(null);
    if (!changed) return;
    const nextClips = timeline.clips.map((c) =>
      c.id === finished.clipId
        ? { ...c, start_sec: finished.curStart, duration_sec: finished.curDuration }
        : c
    );
    onChangeTimeline(
      { ...timeline, clips: nextClips },
      finished.mode === 'move' ? 'Moved Timeline clip' : 'Resized Timeline clip'
    );
  };

  const toggleTrackMute = (trackId: string) => {
    onChangeTimeline(
      { ...timeline, tracks: timeline.tracks.map((tr) => (tr.id === trackId ? { ...tr, muted: !tr.muted } : tr)) },
      'Toggled track mute'
    );
  };

  const toggleTrackSolo = (trackId: string) => {
    onChangeTimeline(
      { ...timeline, tracks: timeline.tracks.map((tr) => (tr.id === trackId ? { ...tr, solo: !tr.solo } : tr)) },
      'Toggled track solo'
    );
  };

  const addQuickClip = () => {
    const tr = timeline.tracks[0];
    if (!tr) return;
    const id = `clip_${Date.now().toString(36).slice(-4)}`;
    const clip: TimelineClip = {
      id,
      track_id: tr.id,
      name: `New Event @ T=${currentTick}s`,
      clip_type: 'resource_change',
      start_sec: Math.min(duration - 15, currentTick),
      duration_sec: 20,
      target_ids: [defaultPrimaryTargetId],
      target_relationship_ids: [],
      target_property: 'capacity_rps',
      target_unit: 'rps',
      composition_op: 'multiply',
      magnitude: 0.75,
      blend_alpha: 0.5,
      priority: 15,
      enabled: true,
      muted: false,
      solo: false,
      keyframes: [],
      params: {},
    };
    onChangeTimeline({ ...timeline, clips: [...timeline.clips, clip] }, `Added clip '${clip.name}'`);
    setSelectedClipIds([id]);
  };

  const addPointMarker = () => {
    const tr = timeline.tracks.find((t) => t.kind === 'failures') ?? timeline.tracks[0];
    if (!tr) return;
    const id = `mk_${Date.now().toString(36).slice(-4)}`;
    const mk: TimelineMarker = {
      id,
      track_id: tr.id,
      time_sec: currentTick,
      name: `Failure Marker @ T=${currentTick}s`,
      marker_type: 'component_failure',
      target_ids: [defaultSecondaryTargetId],
      target_relationship_ids: [],
      params: {},
      enabled: true,
      priority: 20,
    };
    onChangeTimeline({ ...timeline, markers: [...timeline.markers, mk] }, `Added point marker @ T=${currentTick}s`);
    setSelectedMarkerId(id);
  };

  const addCustomTrack = () => {
    const id = `tr_custom_${Date.now().toString(36).slice(-4)}`;
    const tr: TimelineTrack = {
      id,
      name: `Custom Signal #${timeline.tracks.length + 1}`,
      kind: 'custom_signals',
      group: 'Custom',
      color: '#eab308',
      muted: false,
      solo: false,
      collapsed: false,
      order: timeline.tracks.length,
    };
    onChangeTimeline({ ...timeline, tracks: [...timeline.tracks, tr] }, `Added track '${tr.name}'`);
  };

  const duplicateSelectedClips = () => {
    if (selectedClipIds.length === 0) return;
    const clones = timeline.clips
      .filter((c) => selectedClipIds.includes(c.id))
      .map((c, idx) => ({
        ...c,
        id: `${c.id}_dup_${idx}_${Date.now().toString(36).slice(-3)}`,
        name: `${c.name} (copy)`,
        start_sec: Math.min(duration - c.duration_sec, c.start_sec + 5),
      }));
    onChangeTimeline({ ...timeline, clips: [...timeline.clips, ...clones] }, `Duplicated ${clones.length} clip(s)`);
  };

  const deleteSelected = () => {
    if (selectedClipIds.length > 0) {
      const del = new Set(selectedClipIds);
      onChangeTimeline({ ...timeline, clips: timeline.clips.filter((c) => !del.has(c.id)) }, `Deleted ${del.size} clip(s)`);
      setSelectedClipIds([]);
    } else if (selectedMarkerId) {
      onChangeTimeline({ ...timeline, markers: timeline.markers.filter((m) => m.id !== selectedMarkerId) }, 'Deleted point marker');
      setSelectedMarkerId(null);
    }
  };

  const addLocalModifier = () => {
    const lm: LocalPropertyModifier = {
      id: `lm_${Date.now().toString(36).slice(-4)}`,
      name: `Local Cap Mod #${timeline.local_modifiers.length + 1}`,
      target_id: defaultPrimaryTargetId,
      target_property: 'capacity_rps',
      operation: 'multiply',
      value: 0.85,
      order: timeline.local_modifiers.length,
      enabled: true,
    };
    onChangeTimeline({ ...timeline, local_modifiers: [...timeline.local_modifiers, lm] }, `Added local modifier '${lm.name}'`);
  };

  const playheadPct = Math.max(0, Math.min(100, (currentTick / duration) * 100));

  return (
    <div className={`pg2-timeline-root ${expanded ? 'expanded' : ''}`} data-testid="pg2-timeline-editor">
      {/* Transport & Timeline Actions */}
      <div className="pg2-tl-transport">
        <div className="pg2-btn-row">
          <button type="button" className="pg2-btn-sm primary" onClick={onTogglePlay} data-testid="pg2-play-btn">
            {playing ? <Pause size={12} /> : <Play size={12} />} {playing ? 'Pause' : 'Play'}
          </button>
          <button type="button" className="pg2-btn-sm" onClick={onStop} title="Stop"><Square size={12} /></button>
          <button type="button" className="pg2-btn-sm" onClick={onReset} title="Reset to T=0"><RotateCcw size={12} /></button>
          <button type="button" className="pg2-btn-sm" onClick={onStepBackward} title="Step Backward" data-testid="pg2-step-back-btn"><SkipBack size={12} /></button>
          <button type="button" className="pg2-btn-sm" onClick={onStepForward} title="Step Forward" data-testid="pg2-step-fwd-btn"><SkipForward size={12} /></button>

          <select value={speed} onChange={(e) => onSpeedChange(Number(e.target.value))} aria-label="Playback Speed">
            <option value={0.5}>0.5×</option>
            <option value={1}>1×</option>
            <option value={2}>2×</option>
            <option value={4}>4×</option>
            <option value={8}>8×</option>
          </select>

          <button
            type="button"
            className={`pg2-btn-sm ${timeline.loop_enabled ? 'active' : ''}`}
            title="Toggle Loop Region"
            onClick={() => onChangeTimeline({ ...timeline, loop_enabled: !timeline.loop_enabled }, 'Toggled Timeline Loop')}
          >
            <Repeat size={12} /> Loop
          </button>

          <span className="pg2-tl-clock" data-testid="pg2-timeline-clock">
            T = <strong>{currentTick}s</strong> / {duration}s
          </span>
        </div>

        <div className="pg2-btn-row">
          <button type="button" className="pg2-btn-sm" onClick={addQuickClip}><Plus size={12} /> Clip</button>
          <button type="button" className="pg2-btn-sm" onClick={addPointMarker}><Flag size={12} /> Marker</button>
          <button type="button" className="pg2-btn-sm" onClick={addCustomTrack}><Layers size={12} /> Track</button>
          <button type="button" className="pg2-btn-sm" disabled={selectedClipIds.length === 0} onClick={duplicateSelectedClips} title="Duplicate selected clip(s)"><Copy size={12} /></button>
          <button type="button" className="pg2-btn-sm" disabled={selectedClipIds.length === 0 && !selectedMarkerId} onClick={deleteSelected} title="Delete selected"><Trash2 size={12} /></button>
        </div>
      </div>

      {/* Time Ruler + Deterministic Scrubbing + Checkpoints */}
      <div className="pg2-tl-grid">
        <div className="pg2-tl-header-corner">Tracks ({timeline.tracks.length})</div>
        <div
          className="pg2-tl-ruler"
          onClick={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const frac = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
            onSeekTick(Math.round(frac * maxTick));
          }}
        >
          {[0, 15, 30, 45, 60, 75, 90, 105, 120].filter((t) => t <= duration).map((t) => (
            <span
              key={t}
              className="pg2-tl-tick-label"
              style={{
                left: `${(t / duration) * 100}%`,
                transform: t === 0 ? 'translateX(2px)' : t === duration ? 'translateX(-100%)' : 'translateX(-50%)',
              }}
            >
              {t}s
            </span>
          ))}
          {checkpoints.map((cp) => (
            <span
              key={cp.tick}
              className="pg2-tl-cp-dot"
              style={{ left: `${(cp.time_sec / duration) * 100}%` }}
              title={`Deterministic Checkpoint @ T=${cp.time_sec}s`}
            />
          ))}
          {timeline.loop_enabled && (
            <div
              className="pg2-tl-loop-band"
              style={{
                left: `${(timeline.loop_start_sec / duration) * 100}%`,
                width: `${((timeline.loop_end_sec - timeline.loop_start_sec) / duration) * 100}%`,
              }}
            />
          )}
          <div className="pg2-tl-playhead" style={{ left: `${playheadPct}%` }} />
        </div>
      </div>

      {/* Multi-Track Lanes */}
      <div
        className="pg2-tl-tracks-body"
        onPointerMove={handleLanePointerMove}
        onPointerUp={commitDrag}
        onPointerLeave={commitDrag}
      >
        {timeline.tracks.map((tr, trIdx) => {
          const clips = timeline.clips.filter((c) => c.track_id === tr.id);
          const markers = timeline.markers.filter((m) => m.track_id === tr.id);
          return (
            <div key={tr.id} className={`pg2-tl-row ${tr.muted ? 'muted' : ''}`}>
              <div className="pg2-tl-track-label">
                <span className="pg2-swatch" style={{ background: tr.color }} />
                <span className="pg2-tl-track-name" title={`${tr.group}: ${tr.name}`}>{tr.name}</span>
                <button
                  type="button"
                  className={`pg2-ms-btn ${tr.muted ? 'active' : ''}`}
                  title="Mute track"
                  onClick={() => toggleTrackMute(tr.id)}
                >
                  M
                </button>
                <button
                  type="button"
                  className={`pg2-ms-btn ${tr.solo ? 'active' : ''}`}
                  title="Solo track"
                  onClick={() => toggleTrackSolo(tr.id)}
                >
                  S
                </button>
              </div>

              <div className="pg2-tl-lane" ref={trIdx === 0 ? laneRef : undefined}>
                <div className="pg2-tl-playhead" style={{ left: `${playheadPct}%` }} />
                {clips.map((clip) => {
                  const isDragged = dragState?.clipId === clip.id;
                  const dispStart = isDragged ? dragState.curStart : clip.start_sec;
                  const dispDur = isDragged ? dragState.curDuration : clip.duration_sec;
                  const left = (dispStart / duration) * 100;
                  const width = Math.max(2.5, (dispDur / duration) * 100);
                  const isSel = selectedClipIds.includes(clip.id);
                  return (
                    <div
                      key={clip.id}
                      className={`pg2-tl-clip ${isSel ? 'selected' : ''} ${!clip.enabled || clip.muted ? 'muted' : ''}`}
                      style={{ left: `${left}%`, width: `${width}%`, borderColor: tr.color, background: `${tr.color}33` }}
                      data-testid={`pg2-clip-${clip.id}`}
                      title={`${clip.name} · ${clip.target_property} (${clip.composition_op} ${clip.magnitude} ${clip.target_unit}) · [${dispStart}s..${dispStart + dispDur}s]`}
                      onPointerDown={(e) => {
                        e.stopPropagation();
                        setSelectedMarkerId(null);
                        setSelectedClipIds((prev) =>
                          e.shiftKey ? (prev.includes(clip.id) ? prev : [...prev, clip.id]) : [clip.id]
                        );
                        setDragState({
                          clipId: clip.id,
                          mode: 'move',
                          startX: e.clientX,
                          origStart: clip.start_sec,
                          origDuration: clip.duration_sec,
                          curStart: clip.start_sec,
                          curDuration: clip.duration_sec,
                        });
                      }}
                    >
                      <span className="pg2-tl-clip-text">{clip.name}</span>
                      {clip.keyframes.map((kf, kIdx) => (
                        <span
                          key={kIdx}
                          className="pg2-tl-kf-diamond"
                          style={{ left: `${Math.max(4, Math.min(96, ((kf.t - dispStart) / Math.max(1, dispDur)) * 100))}%` }}
                          title={`Keyframe @ T=${kf.t}s -> ${kf.value}`}
                        />
                      ))}
                      <span
                        className="pg2-tl-resize-handle"
                        title="Drag to resize clip duration"
                        onPointerDown={(e) => {
                          e.stopPropagation();
                          setDragState({
                            clipId: clip.id,
                            mode: 'resize',
                            startX: e.clientX,
                            origStart: clip.start_sec,
                            origDuration: clip.duration_sec,
                            curStart: clip.start_sec,
                            curDuration: clip.duration_sec,
                          });
                        }}
                      />
                    </div>
                  );
                })}

                {markers.map((mk) => (
                  <button
                    key={mk.id}
                    type="button"
                    className={`pg2-tl-marker ${selectedMarkerId === mk.id ? 'selected' : ''}`}
                    style={{ left: `${(mk.time_sec / duration) * 100}%`, background: tr.color }}
                    title={`${mk.name} (Point Event @ T=${mk.time_sec}s)`}
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedClipIds([]);
                      setSelectedMarkerId(mk.id);
                    }}
                  />
                ))}
              </div>
            </div>
          );
        })}
      </div>

      {/* Expanded Inspector for Selected Clip / Marker + Optional Local Modifier Stack */}
      {expanded && (
        <div className="pg2-tl-expanded-inspector">
          {selectedClip && (
            <div className="pg2-card">
              <div className="pg2-section-head">
                <strong>Selected Clip: {selectedClip.name}</strong>
                <span className="pg2-muted">Priority {selectedClip.priority}</span>
              </div>
              <div className="pg2-form-grid">
                <label className="pg2-field">
                  <span>Start (s)</span>
                  <input
                    type="number"
                    value={selectedClip.start_sec}
                    onChange={(e) =>
                      onChangeTimeline(
                        { ...timeline, clips: timeline.clips.map((c) => (c.id === selectedClip.id ? { ...c, start_sec: Math.max(0, Number(e.target.value)) } : c)) },
                        'Edited clip start'
                      )
                    }
                  />
                </label>
                <label className="pg2-field">
                  <span>Duration (s)</span>
                  <input
                    type="number"
                    min={1}
                    value={selectedClip.duration_sec}
                    onChange={(e) =>
                      onChangeTimeline(
                        { ...timeline, clips: timeline.clips.map((c) => (c.id === selectedClip.id ? { ...c, duration_sec: Math.max(1, Number(e.target.value)) } : c)) },
                        'Edited clip duration'
                      )
                    }
                  />
                </label>
                <label className="pg2-field">
                  <span>Conflict Composition Op</span>
                  <select
                    value={selectedClip.composition_op}
                    onChange={(e) =>
                      onChangeTimeline(
                        { ...timeline, clips: timeline.clips.map((c) => (c.id === selectedClip.id ? { ...c, composition_op: e.target.value as ConflictCompositionOp } : c)) },
                        'Changed clip composition rule'
                      )
                    }
                  >
                    <option value="add">Add (+)</option>
                    <option value="multiply">Multiply (×)</option>
                    <option value="override">Override</option>
                    <option value="min">Min</option>
                    <option value="max">Max</option>
                    <option value="blend">Blend</option>
                    <option value="priority">Priority</option>
                  </select>
                </label>
                <label className="pg2-field">
                  <span>Magnitude ({selectedClip.target_unit})</span>
                  <input
                    type="number"
                    step="0.05"
                    value={selectedClip.magnitude}
                    onChange={(e) =>
                      onChangeTimeline(
                        { ...timeline, clips: timeline.clips.map((c) => (c.id === selectedClip.id ? { ...c, magnitude: Number(e.target.value) } : c)) },
                        'Edited clip magnitude'
                      )
                    }
                  />
                </label>
                <label className="pg2-field">
                  <span>Priority</span>
                  <input
                    type="number"
                    value={selectedClip.priority}
                    onChange={(e) =>
                      onChangeTimeline(
                        { ...timeline, clips: timeline.clips.map((c) => (c.id === selectedClip.id ? { ...c, priority: Number(e.target.value) } : c)) },
                        'Edited clip priority'
                      )
                    }
                  />
                </label>
              </div>
            </div>
          )}

          {selectedMarker && (
            <div className="pg2-card">
              <strong>Point Event Marker: {selectedMarker.name}</strong>
              <div className="pg2-form-grid">
                <label className="pg2-field">
                  <span>Time (s)</span>
                  <input
                    type="number"
                    value={selectedMarker.time_sec}
                    onChange={(e) =>
                      onChangeTimeline(
                        { ...timeline, markers: timeline.markers.map((m) => (m.id === selectedMarker.id ? { ...m, time_sec: Math.max(0, Number(e.target.value)) } : m)) },
                        'Moved point marker'
                      )
                    }
                  />
                </label>
                <label className="pg2-field">
                  <span>Targets</span>
                  <input type="text" readOnly value={selectedMarker.target_ids.join(', ')} />
                </label>
              </div>
            </div>
          )}

          {/* Optional Local Modifier Stack (Section 16) */}
          <div className="pg2-card">
            <div className="pg2-section-head">
              <strong>Optional Local Property Modifier Stack (Order-Dependent Math)</strong>
              <button type="button" className="pg2-btn-sm" onClick={addLocalModifier}><Plus size={12} /> Add Local Mod</button>
            </div>
            {timeline.local_modifiers.length === 0 ? (
              <p className="pg2-hint">No local ordered property modifiers. Use when e.g. Base → Multiply 0.8 → Add 10 → Clamp order matters.</p>
            ) : (
              timeline.local_modifiers.map((lm) => (
                <div key={lm.id} className="pg2-weight-row">
                  <span><code>{lm.target_id}.{lm.target_property}</code></span>
                  <span>{lm.operation}({lm.value})</span>
                  <button
                    type="button"
                    className="pg2-icon-tiny"
                    onClick={() =>
                      onChangeTimeline(
                        { ...timeline, local_modifiers: timeline.local_modifiers.filter((x) => x.id !== lm.id) },
                        'Removed local modifier'
                      )
                    }
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
