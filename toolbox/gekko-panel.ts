/**
 * gekko-panel — PURE control/observability logic for the Pi control panel (spec 001).
 *
 * The code lives in panel/*.ts; this file re-exports it, so importers keep one path.
 * Those files hold NO Pi imports: every export is a pure function or a plain state
 * object driven by injected dependencies (clock, symlink resolver, read-only tmux
 * driver). That is what makes AC01–AC15 verifiable by the existing guard gate
 * WITHOUT a live Pi, tmux server, network, model or target. The Pi-facing wiring
 * (widget, /gekko-mode + /gekko-panel commands, Alt+G) lives in gekko-guard.ts and
 * is gated on the operator's Pi 1.5.0 probe (plan §6, step 1) — it is NOT here.
 *
 * Authority model (plan §3): mode state lives in-process, keyed to the session and a
 * growing revision. The model has NO tool to change it; only operator callbacks do.
 * Tool outputs / file content are never accepted as mode orders.
 */


export {
  type Activity, type ActivityState, newActivity, onToolEnd, onToolStart, onToolWaiting, type Outcome, projectActivity,
} from "./panel/activity.ts";
export {
  type Admission, type Authorization, authorizedFor, type ChangeClass, classifyChange, classifyChanges, isAttributable, scriptRefs, targetIp,
} from "./panel/admission.ts";
export {
  auditLine, canOfferAggressive, compactView, type GuardHealth, guardStatusLine, MIMICRY_MARK, mimicryNote, redactCommand,
} from "./panel/audit.ts";
export {
  admitChange, BRUTEFORCE_DENY, containerIdentityVerdict, type ContainerPlan, type EgressAction, type EgressConfirmInput,
  egressConfirmLines, type EgressMode, egressRow, type EgressRow, type EgressRowInput, type ExecAction, type ExecConfirmInput,
  execConfirmLines, type ExecInput, execRow, type ExecRow, type ExecRuntime, execSessionDecision, type ExecState, execStateAtLoad,
  execStepKey, otherPlaceShells, placesToProbe, policyOverlayBody, samePlace, techniqueBoard, toggleTechnique,
} from "./panel/exec-mode.ts";
export { handleKey, type MouseEvt, parseMouse, parseUi, serializeUi, toggleAt } from "./panel/input.ts";
export {
  KB_COVERAGE, type KbAccess, type KbAccessType, kbAttribute, type KbFile, kbFiles, type KbLog, kbSummary, kbViewLines, newKbLog, recordKb,
  recordKbFromCommand,
} from "./panel/kb.ts";
export {
  MIRROR_LIST_FORMAT, mirrorDecision, mirrorDetachArgs, type MirrorInput, type MirrorReopenDeps, type MirrorReopenResult, mirrorReopenText,
  mirrorSidMark, mirrorsToReopen, mirrorWindowArgs, mirrorWindowName, type MirrorWindowRow, parseMirrorWindows, reopenMirrorsRun, sendArgs,
  staleMirrors, switchVerdict,
} from "./panel/mirrors.ts";
export { type Mode, modeNotice, type ModeState, newMode, requestMode, resetMode, takeModeNotice } from "./panel/mode.ts";
export {
  filterAppearanceFields, OPERATOR_OVERLAY_WIDTH, type PrefsHit, type PrefsOverlayState, renderPanelFocusBar, renderPolicyOverlay,
  renderPreferencesOverlay, renderShortcutsBar, renderSummaryOverlay, type ShortcutAction, type ShortcutButton, styleOverlayBox,
} from "./panel/overlay.ts";
export {
  ALWAYS_CONFIRM, BRUTEFORCE_MAX_MINS, currentDuration, durationLabel, durationOptions, nextDuration, POLICY_PRESET_MINS,
  POLICY_TECHNIQUES, policyChecked, type PolicyDuration, type PolicyKey, policyMinsFromEnv, type PolicyRow, policyRows, remainingLabel,
  resetPolicyDuration, SESSION_UNTIL, untilFor, type ViewRow, viewRows,
} from "./panel/policy.ts";
export { type PanelIo, panelTick, parseShortstat, readCompactionEnabled } from "./panel/publish.ts";
export {
  FALLBACK_HEX, type Hit, pairCells, type PanelUi, type RailTheme, renderRail, resolveTheme, ROW_CAP, STALE_MS, tmuxConsoleStyle,
} from "./panel/rail.ts";
export { newRuntime, type PanelDetail, panelDetailLines, type PanelRuntime, parseModeCommand, runtime } from "./panel/runtime.ts";
export {
  type AliveResult, captureOwn, CONTAINER_ID_RE, createdResult, creationResult, type ExecMode, isOwn, killResult, liveShellAlive,
  newRegistry, nextShellState, type OpResult, type Probe, pruneClosedShells, refreshShells, registerShell, sendKeysText, type Shell,
  type ShellPlace, type ShellRegistry, type ShellState, socketsToProbe, type TmuxDriver, touchShell, validPlace, validSocketLabel,
} from "./panel/shells.ts";
export {
  APPEARANCE_CHOICES, APPEARANCE_KEYS, type AppearanceChanges, type AppearanceFooter, type AppearanceGreeting, type AppearancePosition,
  type AppearancePrefs, type AppearanceSections, type AppearanceSeparator, type AppearanceTechniques, type AppearanceTheme,
  type AppearanceTmuxStatus, appearanceToMode, type AppearanceWidth, buildPanelState, CARD_IDS, countFindings, DEFAULT_APPEARANCE,
  dockWidthForPreset, extractContainerNetIps, FINDING_STATUSES, type FindingCounts, type FindingSummary, ipv4IntToStr, isTelegramState,
  mergeAppearancePrefs, PANEL_VERSION, type PanelBar, type PanelCard, type PanelExtras, type PanelIndicators, type PanelRow,
  type PanelState, parseAppearancePrefs, parseFindingSummary, parsePanelState, ROLE_RE, separatorGlyph, TELEGRAM_STATES,
  type TelegramState, validateAppearancePrefs, validReportUrl,
} from "./panel/state.ts";
export { type Language, language, setLanguage, t } from "./panel/i18n.ts";
export { NAV_KEYS, navBindings, renderBar, SIDEBAR_KEYS, sidebarBindings } from "./panel/status-bar.ts";
export { oneLine, redactSummary, stripControl, vlen } from "./panel/text.ts";
