import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { IacModal } from '../../src/components/IacModal';
import type { IacEvaluateResult, IacExportResult, InfraModel } from '../../src/types/infratwin';

const { evaluateIacMock, exportIacMock, importIacMock } = vi.hoisted(() => ({
  evaluateIacMock: vi.fn(),
  exportIacMock: vi.fn(),
  importIacMock: vi.fn(),
}));

vi.mock('../../src/api/client', () => ({
  api: {
    evaluateIac: evaluateIacMock,
    exportIac: exportIacMock,
    importIac: importIacMock,
  },
}));

const MIXED_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'pve-1',
      name: 'Proxmox Cluster',
      type_key: 'proxmox',
      type_version: 1,
      properties: { version: '8.3' },
      layout: { x: 0, y: 0 },
    },
    {
      id: 'dk-1',
      name: 'docker-erp-01',
      type_key: 'docker',
      type_version: 1,
      properties: { version: '27.3' },
      layout: { x: 200, y: 0 },
    },
    {
      id: 'pg-1',
      name: 'erp-postgres',
      type_key: 'postgresql',
      type_version: 1,
      properties: { version: '16.4', deployment_mode: 'container' },
      layout: { x: 400, y: 0 },
    },
  ],
  relationships: [
    { id: 'r1', source: 'pg-1', target: 'dk-1', type_key: 'HOSTED_ON', properties: {} },
  ],
};

const SAMPLE_EVAL: IacEvaluateResult = {
  format: 'docker_compose',
  scope: {
    scope_type: 'project',
    scope_id: null,
    scope_label: 'Cały model',
    resolved_component_count: 3,
    warnings: [],
    deployment_boundaries: [{ id: 'host:dk-1', component_ids: ['pg-1'] }],
  },
  counts: {
    SUPPORTED: 1,
    CONDITIONALLY_SUPPORTED: 0,
    UNSUPPORTED: 2,
    INSUFFICIENT_CONFIGURATION: 0,
    EXTERNAL_DEPENDENCY: 0,
  },
  can_generate_strict: false,
  can_generate_compatible_only: true,
  components: [
    {
      id: 'pve-1',
      name: 'Proxmox Cluster',
      type_key: 'proxmox',
      product_label: 'Proxmox VE',
      category: 'Compute',
      component_class: 'hypervisor_cluster',
      deployment_mode: 'hypervisor_cluster',
      deployment_mode_explicit: false,
      runtime_environment: 'proxmox',
      deployment_boundary_id: 'infra',
      deployment_boundary_label: 'Infra',
      status: 'UNSUPPORTED',
      included_in_compatible_only: false,
      reasons: ['Klaster hypervisorów nie może być kontenerem Docker Compose.'],
      missing_requirements: [],
      assumptions: [],
      warnings: [],
      recommended_formats: ['terraform'],
      format_matrix: { docker_compose: 'UNSUPPORTED', terraform: 'UNSUPPORTED', ansible: 'UNSUPPORTED' },
    },
    {
      id: 'pg-1',
      name: 'erp-postgres',
      type_key: 'postgresql',
      product_label: 'PostgreSQL',
      category: 'Database',
      component_class: 'database',
      deployment_mode: 'container',
      deployment_mode_explicit: true,
      runtime_environment: 'docker',
      deployment_boundary_id: 'host:dk-1',
      deployment_boundary_label: 'docker-erp-01',
      status: 'SUPPORTED',
      included_in_compatible_only: true,
      reasons: [],
      missing_requirements: [],
      assumptions: [],
      warnings: [],
      recommended_formats: ['docker_compose'],
      resolved_image: 'postgres:16.4',
      image_source: 'official',
      format_matrix: { docker_compose: 'SUPPORTED', terraform: 'CONDITIONALLY_SUPPORTED', ansible: 'UNSUPPORTED' },
    },
  ],
  external_dependencies: [],
  startup_cycles: [],
  format_notes: {
    ansible: 'Generator Ansible nie jest obecnie zaimplementowany.',
  },
};

const SAMPLE_EXPORT_COMPAT: IacExportResult = {
  format: 'docker_compose',
  mode: 'compatible_only',
  status: 'partial',
  filename: 'docker-compose.yml',
  language: 'yaml',
  code: 'services:\n  erp_postgres:\n    image: postgres:16.4\n',
  artifacts: [
    {
      path: 'compose/dk_1/docker-compose.yml',
      filename: 'dk_1-compose.yml',
      format: 'docker_compose',
      language: 'yaml',
      boundary_id: 'host:dk-1',
      boundary_label: 'docker-erp-01',
      component_ids: ['pg-1'],
      service_count: 1,
      content: 'services:\n  erp_postgres:\n    image: postgres:16.4\n',
      validation: {
        syntax_valid: true,
        semantic_valid: true,
        production_ready: false,
        readiness_note: 'Poprawność składni NIE oznacza gotowości produkcyjnej.',
        warnings: [],
        errors: [],
        checks: [],
      },
    },
    {
      path: 'compose/dk_2/docker-compose.yml',
      filename: 'dk_2-compose.yml',
      format: 'docker_compose',
      language: 'yaml',
      boundary_id: 'host:dk-2',
      boundary_label: 'docker-web-02',
      component_ids: ['web-1'],
      service_count: 1,
      content: 'services:\n  web:\n    image: nginx:1.27-alpine\n',
      validation: {
        syntax_valid: true,
        semantic_valid: true,
        production_ready: false,
        readiness_note: 'Poprawność składni NIE oznacza gotowości produkcyjnej.',
        warnings: [],
        errors: [],
        checks: [],
      },
    },
  ],
  report: {
    format: 'docker_compose',
    mode: 'compatible_only',
    status: 'partial',
    generator_version: '2.0.0',
    scope: {
      scope_type: 'project',
      scope_id: null,
      scope_label: 'Cały model',
      resolved_component_count: 3,
      deployment_boundaries: [{ id: 'host:dk-1', component_ids: ['pg-1'] }],
    },
    included_components: [
      {
        id: 'pg-1',
        name: 'erp-postgres',
        type_key: 'postgresql',
        component_class: 'database',
        deployment_mode: 'container',
        runtime_environment: 'docker',
        compatibility_status: 'SUPPORTED',
        boundary_id: 'host:dk-1',
        artifact_path: 'compose/dk_1/docker-compose.yml',
        image: 'postgres:16.4',
        image_source: 'official',
      },
    ],
    skipped_components: [
      {
        id: 'pve-1',
        name: 'Proxmox Cluster',
        type_key: 'proxmox',
        component_class: 'hypervisor_cluster',
        deployment_mode: 'hypervisor_cluster',
        compatibility_status: 'UNSUPPORTED',
        reasons: ['Klaster hypervisorów nie może być kontenerem Docker Compose.'],
        recommended_formats: ['terraform'],
      },
    ],
    requires_configuration: [],
    external_dependencies: [],
    warnings: [],
    errors: [],
    artifacts: [],
    validation: {
      syntax_valid: true,
      semantic_valid: true,
      production_ready: false,
      readiness_note: 'Poprawność składni NIE oznacza gotowości produkcyjnej.',
      checks: [],
    },
    assumptions: [],
    compatibility_matrix: {},
  },
};

const SAMPLE_EXPORT_STRICT_BLOCKED: IacExportResult = {
  ...SAMPLE_EXPORT_COMPAT,
  mode: 'strict',
  status: 'blocked',
  code: '',
  artifacts: [],
  report: {
    ...SAMPLE_EXPORT_COMPAT.report!,
    mode: 'strict',
    status: 'blocked',
    included_components: [],
    errors: [
      {
        code: 'STRICT_UNSUPPORTED',
        severity: 'error',
        component_id: 'pve-1',
        message: "[Strict] Komponent 'Proxmox Cluster' (proxmox) blokuje generowanie docker_compose.",
      },
    ],
    validation: {
      syntax_valid: false,
      semantic_valid: false,
      production_ready: false,
      readiness_note: 'Generowanie zostało zatrzymane w trybie Strict.',
      checks: [],
    },
  },
};

describe('IacModal compatibility matrix, multi-artifact & strict mode', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    evaluateIacMock.mockResolvedValue(SAMPLE_EVAL);
    exportIacMock.mockImplementation(async (payload: { mode?: string }) =>
      payload.mode === 'strict' ? SAMPLE_EXPORT_STRICT_BLOCKED : SAMPLE_EXPORT_COMPAT
    );
  });

  it('separates automatic compatibility evaluation from explicit audited export, supports multi-artifact switcher & strict mode', async () => {
    render(
      <IacModal
        open
        hasTwin
        model={MIXED_MODEL}
        onClose={vi.fn()}
        onApplyImportedModel={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Eksportuj model jako IaC/i }));

    // Opening export tab calls ONLY read-only evaluateIac — never exportIac automatically
    await waitFor(() => {
      expect(evaluateIacMock).toHaveBeenCalledTimes(1);
    });
    expect(exportIacMock).not.toHaveBeenCalled();
    expect(screen.getByTestId('iac-eval-summary')).toBeTruthy();
    expect(screen.getByTestId('iac-generate-prompt')).toBeTruthy();
    expect(screen.queryByTestId('iac-report-card')).toBeNull();

    // Explicit click on Generate IaC triggers audited exportIac
    fireEvent.click(screen.getByTestId('iac-generate-btn'));
    await waitFor(() => {
      expect(exportIacMock).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('iac-report-card')).toBeTruthy();
    });

    expect(screen.getByTestId('iac-download-report')).toBeTruthy();
    expect(screen.getAllByText(/postgres:16\.4/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Poprawność składni NIE oznacza gotowości produkcyjnej/i)).toBeTruthy();

    // Multi-artifact tab switch
    const artifactTabs = screen.getByTestId('iac-artifact-tabs');
    expect(artifactTabs.textContent).toContain('compose/dk_1/docker-compose.yml');
    fireEvent.click(screen.getByRole('button', { name: /compose\/dk_2\/docker-compose\.yml/i }));
    expect(screen.getByText(/nginx:1\.27-alpine/)).toBeTruthy();

    // Switch to Strict mode -> clears stale generated output without auto-exporting
    fireEvent.change(screen.getByTestId('iac-mode-select'), { target: { value: 'strict' } });
    expect(screen.queryByTestId('iac-report-card')).toBeNull();
    expect(screen.getByTestId('iac-generate-prompt')).toBeTruthy();
    expect(exportIacMock).toHaveBeenCalledTimes(1);

    // Explicit click generates in Strict mode -> displays blocked banner instead of fake YAML
    fireEvent.click(screen.getByTestId('iac-generate-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('iac-blocked-banner')).toBeTruthy();
    });
    expect(exportIacMock).toHaveBeenCalledTimes(2);
    expect(exportIacMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ mode: 'strict', format: 'docker_compose' })
    );
  });

  it('keeps compatibility summary intact and avoids stale output when export returns 403 (viewer role)', async () => {
    exportIacMock.mockRejectedValueOnce(new Error('403 Forbidden: missing model:export'));

    render(
      <IacModal
        open
        hasTwin
        projectId="proj-1"
        model={MIXED_MODEL}
        onClose={vi.fn()}
        onApplyImportedModel={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Eksportuj model jako IaC/i }));
    await waitFor(() => {
      expect(screen.getByTestId('iac-eval-summary')).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId('iac-generate-btn'));
    await waitFor(() => {
      expect(screen.getByText(/403 Forbidden/i)).toBeTruthy();
    });
    expect(screen.getByTestId('iac-eval-summary')).toBeTruthy();
    expect(screen.queryByTestId('iac-report-card')).toBeNull();
  });

  it('passes the newly selected format (not stale closure state) when clicking import preset buttons', async () => {
    importIacMock.mockResolvedValue({
      format: 'docker_compose',
      model: MIXED_MODEL,
      warnings: [],
    });

    render(
      <IacModal
        open
        hasTwin
        projectId="proj-1"
        model={MIXED_MODEL}
        onClose={vi.fn()}
        onApplyImportedModel={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Terraform HCL/i }));
    await waitFor(() => {
      expect(importIacMock).toHaveBeenLastCalledWith(
        expect.objectContaining({ format: 'terraform', project_id: 'proj-1' })
      );
    });

    fireEvent.click(screen.getByRole('button', { name: /Docker Compose \(sieci/i }));
    await waitFor(() => {
      expect(importIacMock).toHaveBeenLastCalledWith(
        expect.objectContaining({ format: 'docker_compose', project_id: 'proj-1' })
      );
    });
  });
});
