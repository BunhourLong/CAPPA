export const ALERT_PRESETS = [
  {
    label: 'Unresolved alerts',
    linkLabel: 'Open unresolved alerts',
    to: '/alerts?status=unresolved',
  },
  {
    label: 'Blocked IP alerts',
    linkLabel: 'Open blocked IP alerts',
    to: '/alerts?blocked_only=true',
  },
] as const;

export function alertIpPath(ip: string): string {
  return `/alerts?${new URLSearchParams({ ip })}`;
}

export function isEditableTarget(target: EventTarget | null): boolean {
  return (
    target instanceof Element && !!target.closest('input, textarea, select, [contenteditable]')
  );
}

export function paletteShortcut(): string {
  return /Mac|iPhone|iPad|iPod/i.test(navigator.platform) ? '⌘K' : 'Ctrl K';
}
