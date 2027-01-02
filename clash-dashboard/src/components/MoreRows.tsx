import { useI18n } from '../i18n';

// Rows that a list shows at first and adds on request: all of a long one take
// too long to render.
export const ROWS = 200;

export function MoreRows({ shown, total, onMore }: { shown: number; total: number; onMore: () => void }) {
  const { t } = useI18n();
  if (total <= shown) return null;
  return (
    <button
      type="button"
      onClick={onMore}
      className="w-full py-3 text-center text-[13px]"
      style={{ color: 'var(--color-text-tertiary)', cursor: 'pointer' }}
    >
      {t('common.rowsShown', { shown, total })}
    </button>
  );
}
