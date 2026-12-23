import {msg} from './i18n';
import {Link, useSearchParams} from 'react-router-dom';
import {Icon} from './Icons';

export function projectPageParams(params: URLSearchParams, page: number) {
  const next = new URLSearchParams(params);
  if (page === 1) next.delete('page');
  else next.set('page', String(page));
  return next;
}

function pageNumbers(page: number, pages: number): (number | '…')[] {
  if (pages <= 7) return Array.from({length: pages}, (_, i) => i + 1);
  if (page <= 4) return [1, 2, 3, 4, 5, '…', pages];
  if (page >= pages - 3) return [1, '…', pages - 4, pages - 3, pages - 2, pages - 1, pages];
  return [1, '…', page - 1, page, page + 1, '…', pages];
}

type Props = {page: number; pages: number; position: 'top' | 'bottom'};

export function ProjectPagination({page, pages, position}: Props) {
  const [params] = useSearchParams();
  if (pages < 2 || page > pages) return null;
  const target = (n: number) => ({search: projectPageParams(params, n).toString()});
  const arrow = (direction: 'prev' | 'next') => {
    const n = direction === 'prev' ? page - 1 : page + 1;
    const icon = <Icon name="chevron" size={18}/>;
    return n < 1 || n > pages
      ? <span className={direction} aria-hidden="true">{icon}</span>
      : <Link className={direction} to={target(n)} rel={direction}
          aria-label={direction === 'prev' ? msg("Предыдущая страница") : msg("Следующая страница")}>{icon}</Link>;
  };
  return (
    <nav className={'portfolio-pagination ' + position}
        aria-label={position === 'top' ? msg("Страницы проектов над списком") : msg("Страницы проектов под списком")}>
      <span className="portfolio-page-info">{msg("Страница {0} из {1}", page, pages)}</span>
      <div className="portfolio-pages">
        {arrow('prev')}
        {pageNumbers(page, pages).map((n, i) => {
          if (n === '…') return <span key={'gap' + i} className="gap" aria-hidden="true">…</span>;
          if (n === page) return <span key={n} aria-current="page">{n}</span>;
          return <Link key={n} to={target(n)} aria-label={msg("Страница {0}", n)}>{n}</Link>;
        })}
        {arrow('next')}
      </div>
    </nav>
  );
}
