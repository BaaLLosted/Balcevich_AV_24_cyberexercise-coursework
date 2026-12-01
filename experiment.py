"""Повторяемый запуск набора заданий. Отрицательный пример проверяется без LLM."""
import argparse
import json
from datetime import datetime
from pathlib import Path

from app import ROOT, Ollama, generate, load_case_and_catalog, save
from domain import plan_techniques


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', default='gemma3:4b')
    parser.add_argument('--host', default='http://127.0.0.1:11434')
    parser.add_argument('--case', action='append', help='ID задания; можно указать несколько раз')
    parser.add_argument('--repeat', type=int, default=1)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--plan-only', action='store_true', help='без загрузки модели и вызовов LLM')
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error('--repeat должен быть положительным')
    suite = json.loads((ROOT / 'examples/suite.json').read_text(encoding='utf-8'))
    if args.case:
        unknown = set(args.case) - {item['id'] for item in suite}
        if unknown:
            parser.error('Неизвестные задания: ' + ', '.join(sorted(unknown)))
        suite = [item for item in suite if item['id'] in args.case]
    client = Ollama(args.model, args.host)
    if not args.plan_only:
        if args.model not in [m['name'] for m in client.models()]:
            parser.error('Модель не найдена: ' + args.model)
    directory = ROOT / 'results' / ('suite_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    directory.mkdir(parents=True)
    summary = {'model': args.model, 'pipeline_version': 3, 'assessment_policy_version': 2,
               'plan_only': args.plan_only,
               'seed': args.seed, 'repeat': args.repeat, 'cases': []}
    path = directory / 'summary.json'
    save(path, summary)
    failed = False
    for entry in suite:
        case_path = ROOT / 'examples' / entry['file']
        case, _, catalog = load_case_and_catalog(case_path)
        row = {'id': entry['id'], 'file': entry['file'], 'input': case,
               'expected_plannable': entry['expected_plannable'], 'runs': []}
        summary['cases'].append(row)
        save(path, summary)
        print('\nЗадание: ' + entry['id'], flush=True)
        try:
            plan = plan_techniques(case.get('initial_facts', []), case.get('required_outcomes', []), catalog)
        except ValueError as exc:
            row.update(plannable=False, reason=str(exc))
            print('План отклонён: ' + str(exc), flush=True)
            failed |= entry['expected_plannable']
        else:
            row.update(plannable=True, plan=plan)
            failed |= not entry['expected_plannable']
            print('План: ' + ' → '.join(plan), flush=True)
            if entry['expected_plannable'] and not args.plan_only:
                for repeat in range(args.repeat):
                    seed = args.seed + repeat
                    try:
                        run = generate(argparse.Namespace(input=str(case_path), model=args.model, seed=seed), client)
                        result = json.loads((run / 'result.json').read_text(encoding='utf-8'))
                        row['runs'].append({'seed': seed, 'directory': str(run.relative_to(ROOT)),
                                            'assessment': result['assessment'],
                                            'domain_issue_count': len(result['domain_check']['issues']),
                                            'seconds': round(sum(m['seconds'] for m in result['metrics'].values()), 2)})
                    except (RuntimeError, ValueError, KeyError, OSError) as exc:
                        row['runs'].append({'seed': seed, 'error': str(exc)})
                        failed = True
                    save(path, summary)
        save(path, summary)
    print('\nСводка: ' + str(path), flush=True)
    return int(failed)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (RuntimeError, ValueError, KeyError, OSError) as exc:
        print('ОШИБКА: ' + str(exc))
        raise SystemExit(1)
