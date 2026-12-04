import { Component, type ErrorInfo, type ReactNode } from 'react';
import { translate } from '../i18n';
import { workspaceStore } from '../state/workspaceStore';

interface LazyErrorBoundaryProps {
  children: ReactNode;
  resetKey?: string | number | boolean;
  onReset?: () => void;
}

interface LazyErrorBoundaryState {
  hasError: boolean;
  message: string;
}

/**
 * INFRA-7: Resilient ErrorBoundary for React.lazy tabs and modal dialogs.
 * Prevents chunk-load or render failures in secondary modules from crashing the entire studio shell.
 */
export class LazyErrorBoundary extends Component<LazyErrorBoundaryProps, LazyErrorBoundaryState> {
  state: LazyErrorBoundaryState = { hasError: false, message: '' };

  static getDerivedStateFromError(error: unknown): LazyErrorBoundaryState {
    return {
      hasError: true,
      message: error instanceof Error ? error.message : String(error),
    };
  }

  componentDidCatch(_error: unknown, _info: ErrorInfo): void {
    // Error message is captured in state for user-visible recovery UI.
  }

  componentDidUpdate(prevProps: LazyErrorBoundaryProps): void {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false, message: '' });
    }
  }

  private handleRetry = (): void => {
    this.setState({ hasError: false, message: '' });
    this.props.onReset?.();
  };

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }
    const locale = workspaceStore.getState().view.locale;
    return (
      <div className="tab-loading-fallback" role="alert" data-testid="lazy-error-fallback">
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 8 }}>
          <strong>{translate(locale, 'common.chunkErrorTitle')}</strong>
          {this.state.message && <small>{this.state.message}</small>}
          <button type="button" className="btn-xs btn-primary" onClick={this.handleRetry}>
            {translate(locale, 'common.retry')}
          </button>
        </div>
      </div>
    );
  }
}
