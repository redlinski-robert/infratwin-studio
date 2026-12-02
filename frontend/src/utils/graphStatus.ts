export function describeGraphStatus(projectedRevision: number, savedRevision: number): string {
  if (projectedRevision === savedRevision) return `Graf aktualny · rewizja ${savedRevision}`;
  if (projectedRevision < 0) return `Graf oczekuje na przygotowanie · rewizja ${savedRevision}`;
  if (projectedRevision > savedRevision) return `Graf dostępny w nowszej rewizji ${projectedRevision}`;
  return `Graf w trakcie aktualizacji · rewizja ${projectedRevision} z ${savedRevision}`;
}
