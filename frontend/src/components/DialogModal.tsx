import { useEffect, useState } from 'react';
import { X } from 'lucide-react';

export interface DialogConfig {
  mode: 'input' | 'confirm';
  title: string;
  message?: string;
  initialValue?: string;
  placeholder?: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: (value?: string) => void;
}

export function DialogModal({
  dialog,
  onClose,
}: {
  dialog: DialogConfig | null;
  onClose: () => void;
}) {
  const [value, setValue] = useState('');

  useEffect(() => {
    setValue(dialog?.initialValue ?? '');
  }, [dialog]);

  if (!dialog) return null;

  const submit = () => {
    if (dialog.mode === 'input' && !value.trim()) return;
    const cb = dialog.onConfirm;
    const val = value.trim();
    onClose();
    cb(dialog.mode === 'input' ? val : undefined);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal-sm"
        role="dialog"
        aria-modal="true"
        aria-label={dialog.title}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <h3>{dialog.title}</h3>
          <button className="icon-btn" onClick={onClose} aria-label="Zamknij">
            <X size={16} />
          </button>
        </div>
        <div className="modal-body">
          {dialog.message && <p className="muted-text">{dialog.message}</p>}
          {dialog.mode === 'input' && (
            <input
              autoFocus
              value={value}
              placeholder={dialog.placeholder ?? 'Wprowadź nazwę...'}
              onChange={(e) => setValue(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') submit();
                if (e.key === 'Escape') onClose();
              }}
            />
          )}
        </div>
        <div className="modal-footer">
          <button onClick={onClose}>Anuluj</button>
          <button
            className={dialog.danger ? 'btn-danger' : 'btn-primary'}
            onClick={submit}
            disabled={dialog.mode === 'input' && !value.trim()}
          >
            {dialog.confirmLabel ?? (dialog.mode === 'confirm' ? 'Potwierdź' : 'Zapisz')}
          </button>
        </div>
      </div>
    </div>
  );
}
