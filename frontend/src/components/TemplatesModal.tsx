import { Sparkles, X } from 'lucide-react';
import type { TemplateSummary } from '../types/infratwin';

interface TemplatesModalProps {
  open: boolean;
  templates: TemplateSummary[];
  busy: boolean;
  onClose: () => void;
  onSelectTemplate: (key: string) => void;
}

export function TemplatesModal({
  open,
  templates,
  busy,
  onClose,
  onSelectTemplate,
}: TemplatesModalProps) {
  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card modal-lg" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>
            <Sparkles size={16} /> Gotowe szablony architektur referencyjnych
          </h3>
          <button className="icon-btn" onClick={onClose}>
            <X size={16} />
          </button>
        </div>
        <div className="modal-body">
          <p className="muted-text">
            Wybierz gotową architekturę, aby wczytać ją do bieżącego edytora (przed trwałym zapisem
            możesz ją dowolnie zmodyfikować).
          </p>
          <div className="template-grid">
            {templates.map((tpl) => (
              <div key={tpl.key} className="template-card">
                <span className="template-badge">{tpl.category}</span>
                <h4>{tpl.name}</h4>
                <p>{tpl.description}</p>
                <div className="template-foot">
                  <small>
                    {tpl.component_count} komponentów · {tpl.relationship_count} relacji
                  </small>
                  <button
                    className="btn-primary"
                    disabled={busy}
                    onClick={() => {
                      onSelectTemplate(tpl.key);
                      onClose();
                    }}
                  >
                    Wczytaj szablon
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
