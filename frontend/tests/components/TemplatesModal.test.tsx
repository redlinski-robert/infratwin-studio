import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { TemplatesModal } from '../../src/components/TemplatesModal';
import { workspaceStore } from '../../src/state/workspaceStore';
import type { CaseStudyDetail, CaseValidationReport, TemplateSummary } from '../../src/types/infratwin';

const mockGetCaseStudy = vi.fn();
const mockValidateCaseStudy = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    getCaseStudy: (...args: unknown[]) => mockGetCaseStudy(...args),
    validateCaseStudy: (...args: unknown[]) => mockValidateCaseStudy(...args),
  },
}));

const SAMPLE_TEMPLATES: TemplateSummary[] = [
  {
    key: 'modular-web-app',
    name: 'Modular Web App',
    description: 'Standard reference 3-tier architecture.',
    category: 'Reference',
    component_count: 5,
    relationship_count: 6,
  },
  {
    key: 'case-study:gitlab-2017-db-outage:default',
    name: 'GitLab.com Production Database Outage (2017)',
    description: 'PostgreSQL primary/standby outage with failed backups.',
    category: 'Historical Case Studies',
    component_count: 10,
    relationship_count: 10,
    case_study_meta: {
      case_id: 'gitlab-2017-db-outage',
      case_version: '1.0.0',
      variant_id: 'default',
      variant_label: 'Jan 2017',
      organization: 'GitLab',
      incident_date: '2017-01-31',
      infrastructure_category: 'database',
      failure_classification: ['data_loss', 'backup_failure'],
      reconstruction_scope: 'partial_reconstruction',
      completeness_status: 'partial',
      engine_support_status: 'PARTIALLY_SUPPORTED',
      comparability_scope: 'gitlab_2017_single_incident',
      variants_count: 1,
      sources_count: 2,
      assumptions_count: 5,
    },
  },
  {
    key: 'case-study:cloudflare-2023-2024-dc-power:before',
    name: 'Cloudflare PDX-04 — Before (2023)',
    description: 'Pre-Code Orange PDX-04 power cascade.',
    category: 'Historical Case Studies',
    component_count: 9,
    relationship_count: 8,
    case_study_meta: {
      case_id: 'cloudflare-2023-2024-dc-power',
      case_version: '1.0.0',
      variant_id: 'before',
      variant_label: 'Before Modernization (2023-11-02)',
      organization: 'Cloudflare',
      incident_date: '2023-11-02',
      infrastructure_category: 'datacenter_power',
      failure_classification: ['physical_power_failure', 'control_plane_vs_data_plane'],
      reconstruction_scope: 'partial_reconstruction',
      completeness_status: 'partial',
      engine_support_status: 'PARTIALLY_SUPPORTED',
      comparability_scope: 'pdx04_2023_cold_dr_full_control_plane',
      variants_count: 2,
      sources_count: 2,
      assumptions_count: 4,
    },
  },
  {
    key: 'case-study:cloudflare-2023-2024-dc-power:after',
    name: 'Cloudflare PDX-04 — After (2024)',
    description: 'Post-Code Orange automated failover.',
    category: 'Historical Case Studies',
    component_count: 13,
    relationship_count: 13,
    case_study_meta: {
      case_id: 'cloudflare-2023-2024-dc-power',
      case_version: '1.0.0',
      variant_id: 'after',
      variant_label: 'After Code Orange (2024-09-25)',
      organization: 'Cloudflare',
      incident_date: '2024-09-25',
      infrastructure_category: 'datacenter_power',
      failure_classification: ['physical_power_failure', 'control_plane_vs_data_plane'],
      reconstruction_scope: 'partial_reconstruction',
      completeness_status: 'partial',
      engine_support_status: 'PARTIALLY_SUPPORTED',
      comparability_scope: 'pdx04_2024_automated_failover_migrated_services',
      variants_count: 2,
      sources_count: 2,
      assumptions_count: 4,
      failure_sim_preset: {
        case_id: 'cloudflare-2023-2024-dc-power',
        variant_id: 'after',
        label: 'PDX-04 Total Power Outage (After Code Orange)',
        failed_component_ids: ['cf-pdx04-facility', 'cf-pdx04-power-a', 'cf-pdx04-power-b'],
        failed_domain_ids: ['fd:pdx04-power'],
        failure_mode: 'hardware_destruction',
        propagation_model: 'deterministic_bfs',
        ha_works: true,
        failover_works: true,
        replication_works: true,
      },
    },
  },
];

const SAMPLE_DETAIL: CaseStudyDetail = {
  metadata: {
    id: 'cloudflare-2023-2024-dc-power',
    version: '1.0.0',
    title: 'Cloudflare PDX-04 Power Failures (2023/2024)',
    organization: 'Cloudflare',
    incident_date: '2023-11-02',
    infrastructure_category: 'datacenter_power',
    failure_classification: ['physical_power_failure'],
    reconstruction_scope: 'partial_reconstruction',
    completeness_status: 'partial',
    engine_support_status: 'PARTIALLY_SUPPORTED',
    engine_support_notes: 'Supports physical power domains and fail-safe data plane.',
    summary: 'Before vs After Code Orange power outage comparison.',
  },
  bundle_digest: 'a'.repeat(64),
  sources: [
    {
      id: 'cf-power-2023',
      title: 'Post-mortem on Cloudflare Control Plane and Analytics outage',
      url: 'https://blog.cloudflare.com/post-mortem-on-cloudflare-control-plane-and-analytics-outage/',
      publisher: 'Cloudflare',
      published_at: '2023-11-04',
      source_type: 'official_postmortem',
      document_sections: ['Power failure cascade'],
      reliability_notes: 'Official post-mortem.',
    },
  ],
  assumptions: {
    reconstruction_disclaimer: 'Partial reconstruction.',
    topology_simplifications: [
      {
        id: 'simp-1',
        variant_id: 'before',
        description: 'Consolidated PDUs into A/B feeds.',
        impact_on_validation: 'Captures common-cause power domain.',
        provenance: { provenance_class: 'DERIVED', confidence_level: 'high' },
      },
    ],
    property_provenance: [
      {
        variant_id: 'after',
        target_kind: 'relationship',
        target_id: 'rel-cp-failover-dr',
        property_key: 'healthcheck_interval_sec',
        value: 30,
        provenance: {
          provenance_class: 'ASSUMED',
          justification: 'Nominal failover healthcheck cadence.',
          confidence_level: 'medium',
        },
      },
    ],
    unknown_dependencies: [],
  },
  variants: [
    {
      variant_id: 'before',
      label: 'Before Modernization (2023-11-02)',
      template_key: 'case-study:cloudflare-2023-2024-dc-power:before',
      incident_date: '2023-11-02',
      comparability_scope: 'pdx04_2023_cold_dr_full_control_plane',
      component_count: 9,
      relationship_count: 8,
    },
    {
      variant_id: 'after',
      label: 'After Code Orange (2024-09-25)',
      template_key: 'case-study:cloudflare-2023-2024-dc-power:after',
      incident_date: '2024-09-25',
      comparability_scope: 'pdx04_2024_automated_failover_migrated_services',
      component_count: 13,
      relationship_count: 13,
      failure_sim_preset: {
        case_id: 'cloudflare-2023-2024-dc-power',
        variant_id: 'after',
        label: 'PDX-04 Total Power Outage (After Code Orange)',
        failed_component_ids: ['cf-pdx04-facility', 'cf-pdx04-power-a', 'cf-pdx04-power-b'],
        failed_domain_ids: ['fd:pdx04-power'],
        failure_mode: 'hardware_destruction',
        propagation_model: 'deterministic_bfs',
        ha_works: true,
        failover_works: true,
        replication_works: true,
      },
    },
  ],
  readme_markdown: '# Cloudflare',
};

const SAMPLE_REPORT: CaseValidationReport = {
  case_id: 'cloudflare-2023-2024-dc-power',
  case_version: '1.0.0',
  title: 'Cloudflare PDX-04 Power Failures (2023/2024)',
  organization: 'Cloudflare',
  incident_date: '2023-11-02',
  reconstruction_scope: 'partial_reconstruction',
  completeness_status: 'partial',
  engine_support_status: 'PARTIALLY_SUPPORTED',
  app_version: '0.3.0-rc.1',
  compute_engine_version: '0.3.0-rc.1',
  bundle_digest: 'a'.repeat(64),
  report_digest: 'b'.repeat(64),
  executed_at_utc: '2026-12-28T15:00:00Z',
  source_model_unmutated: true,
  deterministic_verified: true,
  status_counts: {
    MATCH: 5,
    PARTIAL_MATCH: 1,
    MISMATCH: 0,
    INSUFFICIENT_DATA: 0,
    UNSUPPORTED: 1,
    NOT_EVALUATED: 1,
  },
  validation_coverage_pct: 75,
  hard_regression_gates_passed: true,
  runs: [],
  checks: [
    {
      check_id: 'chk-cf2023-before-data-plane-isolated',
      variant_id: 'before',
      run_id: 'run-before-bfs',
      title: 'Edge Data Plane stays operational',
      metric_type: 'propagation_scope',
      status: 'MATCH',
      reason_code: 'NEGATIVE_CONTROLS_PRESERVED',
      rationale: 'All 1 observed negative-control component(s) remained unaffected.',
      depends_on_assumptions: false,
      comparability_scope: 'pdx04_2023_cold_dr_full_control_plane',
    },
    {
      check_id: 'chk-cf-block-noncomparable-recovery-times',
      variant_id: 'before',
      run_id: 'run-before-bfs',
      title: 'Recovery time scope guard',
      metric_type: 'before_after_comparison',
      status: 'NOT_EVALUATED',
      reason_code: 'INCOMPARABLE_FUNCTIONAL_SCOPE',
      rationale: 'Prohibited across distinct functional scopes.',
      depends_on_assumptions: false,
      comparability_scope: 'cross_incident_recovery_time_guard',
    },
  ],
  sensitivity: {
    methodology_note: 'Evaluated 2 sensitivity scenarios.',
    empirically_invariant_check_ids: ['chk-cf2023-before-data-plane-isolated'],
    assumption_sensitive_check_ids: [],
    scenarios: [],
  },
};

describe('TemplatesModal Historical Case Studies integration', () => {
  beforeEach(() => {
    mockGetCaseStudy.mockReset();
    mockValidateCaseStudy.mockReset();
    workspaceStore.setLocale('en');
  });

  it('filters Historical Case Studies by category, switches Before/After variant, and imports independent copy', () => {
    const onSelectTemplate = vi.fn();
    const onClose = vi.fn();
    render(
      <TemplatesModal
        open={true}
        templates={SAMPLE_TEMPLATES}
        busy={false}
        onClose={onClose}
        onSelectTemplate={onSelectTemplate}
      />
    );

    // Switch to Historical Case Studies tab
    fireEvent.click(screen.getByRole('tab', { name: /Historical Case Studies/i }));
    expect(screen.queryByText('Modular Web App')).toBeNull();
    expect(screen.getByText(/GitLab\.com Production Database Outage/i)).toBeTruthy();

    // Filter by infrastructure type = datacenter_power
    fireEvent.change(screen.getByLabelText('Infrastructure type'), {
      target: { value: 'datacenter_power' },
    });
    expect(screen.queryByText(/GitLab\.com Production Database Outage/i)).toBeNull();

    // Switch Cloudflare variant from before -> after and import independent copy
    const variantSelect = screen.getByLabelText(/Architecture variant cloudflare-2023-2024-dc-power/i);
    fireEvent.change(variantSelect, {
      target: { value: 'case-study:cloudflare-2023-2024-dc-power:after' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Import independent copy' }));
    expect(onSelectTemplate).toHaveBeenCalledWith('case-study:cloudflare-2023-2024-dc-power:after');
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('loads sources/assumptions and executes historical empirical validation comparison', async () => {
    mockGetCaseStudy.mockResolvedValueOnce(SAMPLE_DETAIL);
    mockValidateCaseStudy.mockResolvedValueOnce(SAMPLE_REPORT);

    render(
      <TemplatesModal
        open={true}
        templates={SAMPLE_TEMPLATES}
        busy={false}
        onClose={vi.fn()}
        onSelectTemplate={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('tab', { name: /Historical Case Studies/i }));
    const inspectButtons = screen.getAllByRole('button', { name: 'Sources & Validate' });
    fireEvent.click(inspectButtons[1]);

    await waitFor(() => {
      expect(mockGetCaseStudy).toHaveBeenCalledWith('cloudflare-2023-2024-dc-power');
      expect(screen.getByText(/Post-mortem on Cloudflare Control Plane/i)).toBeTruthy();
      expect(screen.getByText(/rel-cp-failover-dr\.healthcheck_interval_sec/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Run historical validation' }));

    await waitFor(() => {
      expect(mockValidateCaseStudy).toHaveBeenCalledWith('cloudflare-2023-2024-dc-power', {
        include_sensitivity: true,
        verify_determinism: false,
      });
      expect(screen.getByText('MATCH: 5')).toBeTruthy();
      expect(screen.getByText('NOT_EVALUATED: 1')).toBeTruthy();
      expect(screen.getByText(/Edge Data Plane stays operational/i)).toBeTruthy();
    });
  });

  it('renders full Polish i18n labels when locale is switched to pl', () => {
    workspaceStore.setLocale('pl');
    render(
      <TemplatesModal
        open={true}
        templates={SAMPLE_TEMPLATES}
        busy={false}
        onClose={vi.fn()}
        onSelectTemplate={vi.fn()}
      />
    );
    expect(
      screen.getByText('Szablony architektur i historyczne przypadki referencyjne')
    ).toBeTruthy();
    expect(screen.getByRole('tab', { name: /Szablony referencyjne/i })).toBeTruthy();
  });

  it('triggers onLoadAndOpenFailureSim with the selected variant template key when failure_sim_preset is present', () => {
    const onLoadAndOpenFailureSim = vi.fn();
    const onClose = vi.fn();
    render(
      <TemplatesModal
        open={true}
        templates={SAMPLE_TEMPLATES}
        busy={false}
        onClose={onClose}
        onSelectTemplate={vi.fn()}
        onLoadAndOpenFailureSim={onLoadAndOpenFailureSim}
      />
    );

    fireEvent.click(screen.getByRole('tab', { name: /Historical Case Studies/i }));
    const variantSelect = screen.getByLabelText(/Architecture variant cloudflare-2023-2024-dc-power/i);
    fireEvent.change(variantSelect, {
      target: { value: 'case-study:cloudflare-2023-2024-dc-power:after' },
    });

    fireEvent.click(screen.getByRole('button', { name: /Load & simulate outage/i }));
    expect(onLoadAndOpenFailureSim).toHaveBeenCalledWith(
      'case-study:cloudflare-2023-2024-dc-power:after'
    );
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('auto-opens a specific Historical Case Study detail when initialCaseId is supplied from the start screen', async () => {
    mockGetCaseStudy.mockResolvedValueOnce(SAMPLE_DETAIL);
    render(
      <TemplatesModal
        open={true}
        templates={SAMPLE_TEMPLATES}
        busy={false}
        initialTab="case_studies"
        initialCaseId="cloudflare-2023-2024-dc-power"
        onClose={vi.fn()}
        onSelectTemplate={vi.fn()}
        onLoadAndOpenFailureSim={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(mockGetCaseStudy).toHaveBeenCalledWith('cloudflare-2023-2024-dc-power');
      expect(screen.getByText(/Cloudflare PDX-04 Power Failures/i)).toBeTruthy();
    });
  });
});
