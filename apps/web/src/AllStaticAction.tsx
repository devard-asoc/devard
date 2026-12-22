import {useId, type MouseEventHandler} from 'react';
import {Icon} from './Icons';

export function AllStaticAction({source, disabled, pending, onClick}: {
  source: 'zip' | 'gitlab';
  disabled: boolean;
  pending: boolean;
  onClick: MouseEventHandler<HTMLButtonElement>;
}) {
  const description = useId();
  return <div className="all-static-action">
    <button type="button" disabled={disabled || pending} aria-describedby={description} onClick={onClick}>
      <Icon name="play" size={16}/>
      {pending ? 'Готовим запуск…' : 'Запустить все статические сканеры'}
    </button>
    <p className="muted" id={description}>
      {source === 'zip'
        ? 'Загрузим ZIP или используем уже проверенный архив. Предварительные фильтры и исключения не применяются. Для SonarQube нужен импорт из GitLab.'
        : 'Импортируем выбранный коммит и запустим все подходящие сканеры. Для SonarQube нужна настроенная привязка к этой ветке GitLab.'}
    </p>
  </div>;
}
