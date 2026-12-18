import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { IAMRoleRecord } from '../types';

interface RolePickerProps {
  value: string;
  customRoles: IAMRoleRecord[];
  onChange: (role: string) => void;
  onRequestCreateCustomRole: () => void;
  disabled?: boolean;
  compact?: boolean;
}

const BUILTIN_ROLES: Array<{ name: string; label: string; hint: string }> = [
  { name: 'viewer', label: 'Viewer', hint: 'Read-only, deep config redacted' },
  { name: 'operator', label: 'Operator', hint: 'Incident triage, HITL & halt' },
  { name: 'admin', label: 'Admin', hint: 'Full system, config & IAM control' },
];

export const RolePicker: React.FC<RolePickerProps> = ({
  value,
  customRoles,
  onChange,
  onRequestCreateCustomRole,
  disabled = false,
  compact = false,
}) => {
  const [open, setOpen] = useState(false);
  const [submenuOpen, setSubmenuOpen] = useState(false);
  const [menuPos, setMenuPos] = useState<{ top: number; left: number; flipLeft: boolean }>({
    top: 0,
    left: 0,
    flipLeft: false,
  });
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const updateMenuPosition = () => {
    if (!buttonRef.current) return;
    const rect = buttonRef.current.getBoundingClientRect();
    const menuWidth = 236;
    const maxLeft = Math.max(8, window.innerWidth - menuWidth - 8);
    const left = Math.min(rect.left, maxLeft);
    const flipLeft = left + menuWidth + 240 > window.innerWidth;
    setMenuPos({
      top: rect.bottom + 4,
      left,
      flipLeft,
    });
  };

  useEffect(() => {
    if (!open) return;
    updateMenuPosition();

    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (buttonRef.current?.contains(target)) return;
      if (menuRef.current?.contains(target)) return;
      setOpen(false);
      setSubmenuOpen(false);
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        setSubmenuOpen(false);
      }
    };
    const handleViewportChange = () => {
      setOpen(false);
      setSubmenuOpen(false);
    };

    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('scroll', handleViewportChange, true);
    window.addEventListener('resize', handleViewportChange);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('scroll', handleViewportChange, true);
      window.removeEventListener('resize', handleViewportChange);
    };
  }, [open]);

  const selectedCustom = customRoles.find((r) => r.name === value);
  const selectedBuiltin = BUILTIN_ROLES.find((r) => r.name === value);
  const displayLabel = selectedCustom
    ? `${selectedCustom.display_name || selectedCustom.name} (custom)`
    : selectedBuiltin
      ? selectedBuiltin.label
      : value;

  const menuContent = open ? (
    <div
      ref={menuRef}
      style={{
        position: 'fixed',
        top: `${menuPos.top}px`,
        left: `${menuPos.left}px`,
        minWidth: '236px',
        zIndex: 9999,
        backgroundColor: '#0f172a',
        border: '1px solid rgba(148, 163, 184, 0.28)',
        borderRadius: '8px',
        boxShadow: '0 16px 36px rgba(0, 0, 0, 0.65)',
        padding: '4px',
      }}
    >
      {BUILTIN_ROLES.map((r) => {
        const active = value === r.name;
        return (
          <button
            key={r.name}
            type="button"
            onClick={() => {
              onChange(r.name);
              setOpen(false);
              setSubmenuOpen(false);
            }}
            style={{
              width: '100%',
              textAlign: 'left',
              padding: '7px 10px',
              borderRadius: '6px',
              border: 'none',
              backgroundColor: active ? 'rgba(56, 189, 248, 0.16)' : 'transparent',
              color: active ? '#38bdf8' : '#e2e8f0',
              cursor: 'pointer',
              display: 'flex',
              flexDirection: 'column',
              gap: '1px',
            }}
          >
            <span style={{ fontSize: '0.78rem', fontWeight: 600 }}>{r.label}</span>
            <span style={{ fontSize: '0.66rem', color: '#94a3b8' }}>{r.hint}</span>
          </button>
        );
      })}

      <div style={{ height: '1px', backgroundColor: 'rgba(148, 163, 184, 0.18)', margin: '4px 2px' }} />

      {customRoles.length === 0 ? (
        <button
          type="button"
          onClick={() => {
            setOpen(false);
            setSubmenuOpen(false);
            onRequestCreateCustomRole();
          }}
          style={{
            width: '100%',
            textAlign: 'left',
            padding: '7px 10px',
            borderRadius: '6px',
            border: 'none',
            backgroundColor: 'transparent',
            color: '#38bdf8',
            fontSize: '0.78rem',
            fontWeight: 600,
            cursor: 'pointer',
          }}
        >
          + Add Custom Role...
        </button>
      ) : (
        <div
          style={{ position: 'relative' }}
          onMouseEnter={() => setSubmenuOpen(true)}
        >
          <button
            type="button"
            onClick={() => setSubmenuOpen((prev) => !prev)}
            style={{
              width: '100%',
              textAlign: 'left',
              padding: '7px 10px',
              borderRadius: '6px',
              border: 'none',
              backgroundColor: submenuOpen || selectedCustom ? 'rgba(56, 189, 248, 0.12)' : 'transparent',
              color: '#7dd3fc',
              fontSize: '0.78rem',
              fontWeight: 600,
              cursor: 'pointer',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
            }}
          >
            <span>Custom Roles ({customRoles.length})</span>
            <span>▸</span>
          </button>

          {submenuOpen && (
            <div
              style={{
                position: 'absolute',
                top: 0,
                ...(menuPos.flipLeft
                  ? { right: 'calc(100% + 4px)' }
                  : { left: 'calc(100% + 4px)' }),
                minWidth: '232px',
                maxHeight: '260px',
                overflowY: 'auto',
                zIndex: 10000,
                backgroundColor: '#0f172a',
                border: '1px solid rgba(148, 163, 184, 0.28)',
                borderRadius: '8px',
                boxShadow: '0 16px 36px rgba(0, 0, 0, 0.7)',
                padding: '4px',
              }}
            >
              {customRoles.map((cr) => {
                const active = value === cr.name;
                return (
                  <button
                    key={cr.name}
                    type="button"
                    onClick={() => {
                      onChange(cr.name);
                      setOpen(false);
                      setSubmenuOpen(false);
                    }}
                    style={{
                      width: '100%',
                      textAlign: 'left',
                      padding: '7px 10px',
                      borderRadius: '6px',
                      border: 'none',
                      backgroundColor: active ? 'rgba(56, 189, 248, 0.16)' : 'transparent',
                      color: active ? '#38bdf8' : '#e2e8f0',
                      cursor: 'pointer',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '1px',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' }}>
                      <span className="mono" style={{ fontSize: '0.76rem', fontWeight: 600 }}>{cr.name}</span>
                      <span style={{ fontSize: '0.65rem', color: '#94a3b8' }}>{cr.scopes.length} scopes</span>
                    </div>
                    {cr.description && (
                      <span style={{ fontSize: '0.66rem', color: '#94a3b8', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {cr.description}
                      </span>
                    )}
                  </button>
                );
              })}
              <div style={{ height: '1px', backgroundColor: 'rgba(148, 163, 184, 0.18)', margin: '4px 2px' }} />
              <button
                type="button"
                onClick={() => {
                  setOpen(false);
                  setSubmenuOpen(false);
                  onRequestCreateCustomRole();
                }}
                style={{
                  width: '100%',
                  textAlign: 'left',
                  padding: '7px 10px',
                  borderRadius: '6px',
                  border: 'none',
                  backgroundColor: 'transparent',
                  color: '#38bdf8',
                  fontSize: '0.76rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                + Create Custom Role...
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  ) : null;

  return (
    <div style={{ position: 'relative', display: 'inline-block', width: compact ? 'auto' : '100%' }}>
      <button
        ref={buttonRef}
        type="button"
        disabled={disabled}
        onClick={() => {
          if (!open) updateMenuPosition();
          setOpen((prev) => !prev);
          setSubmenuOpen(false);
        }}
        style={{
          width: compact ? 'auto' : '100%',
          minWidth: compact ? '138px' : undefined,
          padding: compact ? '4px 10px' : '7px 10px',
          borderRadius: '6px',
          backgroundColor: 'rgba(15, 23, 42, 0.85)',
          border: '1px solid var(--border-medium)',
          color: '#f8fafc',
          fontSize: compact ? '0.76rem' : '0.8rem',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '8px',
          cursor: disabled ? 'not-allowed' : 'pointer',
          opacity: disabled ? 0.6 : 1,
        }}
      >
        <span className={selectedCustom ? 'mono' : undefined} style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {displayLabel}
        </span>
        <span style={{ fontSize: '0.68rem', color: '#94a3b8' }}>▾</span>
      </button>

      {typeof document !== 'undefined' && menuContent ? createPortal(menuContent, document.body) : null}
    </div>
  );
};
