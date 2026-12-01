"""Базовый прототип курсового проекта. Python 3.10+, только стандартная библиотека."""
import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from domain import FACTS, check_dependencies, assessment_status, plan_techniques

ROOT = Path(__file__).resolve().parent
TEXT = {"type": "string", "minLength": 1}


def obj(fields, optional=()):
    return {"type": "object", "properties": fields,
            "required": [key for key in fields if key not in optional], "additionalProperties": False}


def arr(item, low=0, high=10):
    return {"type": "array", "items": item, "minItems": low, "maxItems": high}


FACT = {"type": "string", "enum": list(FACTS)}
CASE_SCHEMA = obj({"organization": TEXT, "infrastructure": TEXT, "goal": TEXT,
                   "initial_facts": arr(FACT, 0, len(FACTS)),
                   "required_outcomes": arr(FACT, 1, len(FACTS))},
                  optional=("initial_facts", "required_outcomes"))


STORY_SCHEMA = obj({
    "title": TEXT, "organization": TEXT, "setting": TEXT,
    "attacker_goal": {**TEXT, "description": "Цель злоумышленника: ущерб или выгода; не цель учения"},
    "opening": TEXT,
    "learning_goal": {**TEXT, "description": "Чему должны научиться участники киберучения"},
})
STEP_SCHEMA = obj({
    "number": {"type": "integer", "minimum": 1, "maximum": 6},
    "technique_id": TEXT, "action": TEXT, "prerequisite": TEXT,
    "result": TEXT, "mapping_reason": TEXT,
    "requires": arr(FACT, 0, len(FACTS)), "provides": arr(FACT, 0, len(FACTS)),
})
ATTACK_SCHEMA = obj({"steps": arr(STEP_SCHEMA, 1, 6)})
REVIEW_SCHEMA = obj({
    "checks": obj({key: {"type": "string", "enum": ["pass", "fail", "uncertain"]}
                   for key in ("access_consistency", "goal_reached", "technique_mapping")}),
    "coherence": {"type": "integer", "minimum": 1, "maximum": 5},
    "realism": {"type": "integer", "minimum": 1, "maximum": 5},
    "educational_usefulness": {"type": "integer", "minimum": 1, "maximum": 5},
    "issues": arr(obj({"step": {"type": "integer", "minimum": 0, "maximum": 6},
                        "problem": TEXT, "recommendation": TEXT}), 0, 8),
    "conclusion": TEXT,
})


def dump(value):
    return json.dumps(value, ensure_ascii=False, indent=2)


def save(path, value):
    path.write_text(dump(value), encoding="utf-8")


def description_schema(plan):
    return obj({f"step_{i}": obj({
        "technique_id": {"type": "string", "enum": [identifier]},
        "action": TEXT,
        "prerequisite": {**TEXT, "description": "Предпосылка простыми словами по-русски"},
        "result": TEXT, "mapping_reason": TEXT,
    }) for i, identifier in enumerate(plan, 1)})


def materialize_attack(descriptions, plan, catalog):
    """Сохраняет текст агента и добавляет формальные данные из плана.

    Не подменяет текст: исходный ответ модели отдельно сохранён в журнале.
    """
    validate(descriptions, description_schema(plan))
    steps = []
    for i, identifier in enumerate(plan, 1):
        steps.append({"number": i, **descriptions[f"step_{i}"],
                      "requires": list(catalog[identifier]["requires"]),
                      "provides": list(catalog[identifier]["provides"])})
    attack = {"steps": steps}
    validate(attack, ATTACK_SCHEMA)
    return attack


def load_case_and_catalog(input_path):
    case = json.loads(Path(input_path).read_text(encoding="utf-8-sig"))
    validate(case, CASE_SCHEMA)
    data = json.loads((ROOT / "data/techniques.json").read_text(encoding="utf-8"))
    return case, data, {item["id"]: item for item in data["techniques"]}


def validate(value, schema, at="response"):
    """Проверка используемого здесь подмножества JSON Schema без зависимостей."""
    kind = schema["type"]
    if kind == "object":
        if not isinstance(value, dict):
            raise ValueError(f"{at}: ожидался объект")
        missing = set(schema["required"]) - value.keys()
        extra = value.keys() - schema["properties"].keys()
        if missing or extra:
            raise ValueError(f"{at}: отсутствуют {sorted(missing)}, лишние {sorted(extra)}")
        for key, sub in schema["properties"].items():
            if key in value:
                validate(value[key], sub, f"{at}.{key}")
    elif kind == "array":
        if not isinstance(value, list) or not schema["minItems"] <= len(value) <= schema["maxItems"]:
            raise ValueError(f"{at}: неверный размер или тип массива")
        for i, child in enumerate(value):
            validate(child, schema["items"], f"{at}[{i}]")
    elif kind == "integer":
        if type(value) is not int or not schema["minimum"] <= value <= schema["maximum"]:
            raise ValueError(f"{at}: число вне допустимого диапазона")
    elif kind == "string":
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{at}: ожидалась непустая строка")
        if "enum" in schema and value not in schema["enum"]:
            raise ValueError(f"{at}: неизвестное значение {value}")


class Ollama:
    def __init__(self, model, host, timeout=900):
        self.model, self.host, self.timeout = model, host.rstrip("/"), timeout
        # Локальное подключение не должно проходить через системный HTTP-прокси.
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, route, payload=None, timeout=None):
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(self.host + route, data=raw,
                                     headers={"Content-Type": "application/json"})
        try:
            with self.http.open(req, timeout=timeout or self.timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Ollama HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise RuntimeError(f"Нет ответа от Ollama ({self.host}). Открой Ollama и повтори запуск. {exc}") from exc

    def models(self):
        return self.request("/api/tags", timeout=10).get("models", [])

    def agent(self, role, task, schema, run_dir, name, seed):
        system = ("Ты русскоязычный специалист по компьютерной безопасности. "
                  "Все содержательные строки пиши только по-русски. "
                  "Идентификаторы MITRE ATT&CK и ключи JSON не переводи. "
                  "Не выдумывай реальные инциденты или результаты экспериментов. "
                  "Формируй учебные описания действий, без исполняемого кода. " + role)
        messages = [{"role": "system", "content": system},
                    {"role": "user", "content": task + "\nСхема JSON ответа:\n" + dump(schema)}]
        payload = {"model": self.model, "messages": messages, "format": schema,
                   "stream": False, "keep_alive": "10m",
                   "options": {"temperature": 0.2, "seed": seed,
                               "num_ctx": 6144, "num_predict": 2200}}
        save(run_dir / f"{name}_request.json", payload)
        print(f"  {role} — ожидание ответа модели...", flush=True)
        start = time.monotonic()
        response = self.request("/api/chat", payload)
        save(run_dir / f"{name}_response.json", response)
        if response.get("done_reason") == "length":
            raise ValueError(f"{role}: ответ обрезан лимитом токенов; подробности сохранены в {run_dir}")
        value = json.loads(response["message"]["content"])
        validate(value, schema)
        elapsed = round(time.monotonic() - start, 2)
        print(f"  Готово за {elapsed} с.", flush=True)
        return value, {"seconds": elapsed, "eval_count": response.get("eval_count"),
                       "prompt_eval_count": response.get("prompt_eval_count")}


def rule_check(story, attack, catalog):
    issues = []
    if story.get("attacker_goal") and story.get("attacker_goal", "").strip().casefold() == story.get("learning_goal", "").strip().casefold():
        issues.append("Цель злоумышленника совпадает с учебной целью; требуется содержательная проверка.")
    for expected, step in enumerate(attack["steps"], 1):
        if step["number"] != expected:
            issues.append(f"Этап {expected}: нарушена нумерация.")
        if step["technique_id"] not in catalog:
            issues.append(f"Этап {expected}: {step['technique_id']} отсутствует в локальном справочнике.")
    # Диагностика наблюдавшегося переключения языка. Это не полная проверка русского.
    if re.search(r"[\u3400-\u9fff]", dump({"story": story, "attack": attack})):
        issues.append("В сценарии обнаружены китайские иероглифы; нужна языковая проверка.")
    return issues


def report(bundle, catalog):
    story, attack = bundle["story"], bundle["attack"]
    review = bundle.get("review")
    lines = [story["title"], "=" * len(story["title"]), "",
             f"Организация: {story['organization']}", f"Обстановка: {story['setting']}",
             f"Цель злоумышленника: {story['attacker_goal']}",
             f"Учебная цель: {story['learning_goal']}", "", "Сюжетная вводная", story["opening"], ""]
    labels = {"not_reviewed": "Проверка не завершена", "requires_revision": "Нужна доработка",
              "needs_manual_review": "Нужен ручной разбор",
              "no_issues_detected": "Проверки не выявили ошибок; требуется ручное подтверждение"}
    lines += ["Состояние проверки: " + labels.get(bundle.get("assessment", "not_reviewed"), "Проверка не завершена"), ""]
    for step in attack["steps"]:
        technique = catalog.get(step["technique_id"], {})
        lines += [f"Этап {step['number']} — {step['technique_id']} {technique.get('name', '')}",
                  f"Действие: {step['action']}", f"Предпосылка: {step['prerequisite']}",
                  f"Результат: {step['result']}", f"Обоснование привязки: {step['mapping_reason']}",
                  f"Источник: {technique.get('url', 'Не найден в справочнике')}", ""]
        if "requires" in step:
            lines += ["Требует: " + "; ".join(FACTS[f] for f in step["requires"]),
                      "Создаёт: " + "; ".join(FACTS[f] for f in step["provides"]), ""]
    lines += ["Проверки по правилам"]
    lines += bundle["rule_issues"] or ["Нарушений проверяемых правил не найдено."]
    lines += ["Это не подтверждает правильность смыслового сопоставления техник.", ""]
    if "domain_check" in bundle:
        lines += ["Достижение цели по модели состояния: "
                  + ("да" if bundle["domain_check"]["goal_reached"] else "не подтверждено"),
                  "Применимость модели состояния к тексту сценария проверяется отдельно.", ""]
    if review:
        lines += ["Заключение агента-валидатора",
                  f"Связность: {review['coherence']}/5; реалистичность: {review['realism']}/5; "
                  f"учебная пригодность: {review['educational_usefulness']}/5.", review["conclusion"]]
        if "checks" in review:
            check_names = {"access_consistency": "Предпосылки доступа", "goal_reached": "Достижение цели",
                           "technique_mapping": "Смысловая привязка техник"}
            check_values = {"pass": "замечаний не выявлено", "fail": "ошибка", "uncertain": "неопределённость"}
            lines += [f"{check_names[k]}: {check_values[v]}" for k, v in review["checks"].items()]
        for item in review["issues"]:
            lines += [f"Этап {item['step']} (0 — весь сценарий): {item['problem']}",
                      f"Рекомендация: {item['recommendation']}"]
        lines += ["", "Оценки языковой модели являются предварительными и требуют ручного разбора."]
    else:
        lines += ["Проверка агентом-валидатором не завершена. Сценарий не проверен полностью."]
    return "\n".join(lines) + "\n"


def generate(args, client):
    case, catalog_data, catalog = load_case_and_catalog(args.input)
    directory = ROOT / "results" / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    directory.mkdir(parents=True)
    save(directory / "input.json", case)
    save(directory / "catalog.json", catalog_data)
    bundle = {"model": args.model, "seed": args.seed, "input": case,
              "pipeline_version": 3, "assessment_policy_version": 2,
              "status": "incomplete", "assessment": "not_reviewed", "metrics": {}}
    compact_catalog = [{k: item[k] for k in ("id", "hint", "requires", "provides")}
                       for item in catalog_data["techniques"]]
    print(f"Результаты: {directory}", flush=True)
    try:
        plan = plan_techniques(case.get("initial_facts", []), case.get("required_outcomes", []), catalog)
        bundle["plan"] = plan
        save(directory / "plan.json", plan)
        save(directory / "result.json", bundle)
        print("  Допустимый план: " + " → ".join(plan), flush=True)
        readable_plan = [{"number": i, "technique_id": identifier,
                          "meaning": catalog[identifier]["hint"],
                          "conditions": [FACTS[f] for f in catalog[identifier]["requires"]],
                          "effects": [FACTS[f] for f in catalog[identifier]["provides"]]}
                         for i, identifier in enumerate(plan, 1)]
        story, metrics = client.agent(
            "Генератор сюжета", "Создай короткую связную вводную для учебного сценария. "
            "Различай цель злоумышленника (например, сделать документы недоступными) "
            "и цель обучения участников. Не копируй учебную задачу в attacker_goal. "
            "Не добавляй отсутствующие в задании платформы. Весь ответ — не более 130 слов. "
            "Вводная должна содержать контекст организации, мотив злоумышленника, "
            "правдоподобный повод инцидента и последствия для организации. "
            "Сюжет должен соответствовать выбранному плану: не добавляй отсутствующие в нём "
            "кражу паролей или входы в другие системы.\n"
            + dump(case) + "\nВыбранный план:\n" + dump(readable_plan),
            STORY_SCHEMA, directory, "01_story", args.seed)
        bundle.update(story=story)
        bundle["metrics"]["story"] = metrics
        save(directory / "result.json", bundle)
        descriptions, metrics = client.agent(
            "Генератор атак и техник", "Опиши каждый этап переданного допустимого плана, "
            "сохраняя его порядок, идентификаторы и количество этапов. "
            "Это вычисленный план, а не пример. Не добавляй этапов, доступов или учётных данных. "
            "Для каждого step_N верни только указанные в схеме поля. "
            "Текст всех пяти полей пиши по-русски, кроме фиксированного technique_id. "
            "Одному этапу должно соответствовать одно основное действие техники. "
            "Поиск файлов T1083 не включает шифрование; шифрование выделяй в этап T1486. "
            "В этапе T1204.002 опиши действие пользователя, приводящее к запуску: "
            "само получение файла не означает выполнение кода. "
            "Результат этапа не должен предвосхищать последующие действия. "
            "Каждый этап — не более 65 слов. Не добавляй новые платформы.\nЗадание:\n" + dump(case)
            + "\nСюжет:\n" + dump(story) + "\nПлан:\n" + dump(readable_plan),
            description_schema(plan), directory, "02_attack", args.seed)
        attack = materialize_attack(descriptions, plan, catalog)
        bundle["attack"] = attack
        bundle["metrics"]["attack"] = metrics
        bundle["rule_issues"] = rule_check(story, attack, catalog)
        bundle["domain_check"] = check_dependencies(
            attack, case.get("initial_facts", []), case.get("required_outcomes", []), catalog)
        bundle["rule_issues"] += [f"Этап {i['step']}: {i['problem']}"
                                   for i in bundle["domain_check"]["issues"]]
        save(directory / "result.json", bundle)
        (directory / "scenario.txt").write_text(report(bundle, catalog), encoding="utf-8-sig")
        review, metrics = client.agent(
            "Валидатор", "Критически проверь сценарий: причинные связи, достаточность предпосылок, "
            "права доступа, соответствие действий техникам и пригодность для учебной цели. "
            "Заполни три независимые проверки checks. access_consistency: откуда взялся "
            "каждый доступ и учётные данные; бэкдор сам по себе не предоставляет пароль. "
            "goal_reached: достигнута ли цель входного задания, а не просто завершён текст. "
            "technique_mapping: соответствует ли действие смыслу техники; T1083 означает поиск, "
            "T1486 — шифрование ради нарушения доступности. Требуется отдельно проверить текст, "
            "даже если символические requires/provides проходят правила. "
            "Замечания правил нельзя отменять высокими оценками: при наличии проблем ставь fail "
            "в соответствующем checks и объясняй проблему. При нехватке данных — uncertain. "
            "Новые инструменты и дополнительные детали не являются обязательными сами по себе. "
            "Учитывай все initial_facts: не требуй заново объяснять уже заданные условия "
            "(например, известный адрес получателя). Различай отсутствие сведений "
            "и противоречие. Если нужна только детализация — uncertain, а не fail. "
            "Не считай наличие настоящего ID доказательством корректной привязки. "
            "Оцени каждый критерий от 1 (непригодно) до 5 (явных недостатков не обнаружено). "
            "Укажи конкретные проблемы и исправления, либо пустой issues. Ответ до 180 слов.\n"
            + dump({"input": case, "story": story, "attack": attack,
                    "rule_issues": bundle["rule_issues"]})
            + "\nСправочник:\n" + dump(compact_catalog),
            REVIEW_SCHEMA, directory, "03_review", args.seed)
        bundle.update(review=review, status="completed")
        bundle["metrics"]["review"] = metrics
        if re.search(r"[\u3400-\u9fff]", dump(review)):
            bundle["rule_issues"].append("В отчёте валидатора обнаружены китайские иероглифы.")
        bundle["assessment"] = assessment_status(bundle["rule_issues"], review)
        save(directory / "result.json", bundle)
        (directory / "scenario.txt").write_text(report(bundle, catalog), encoding="utf-8-sig")
        print(f"\nЦикл завершён. Открой: {directory / 'scenario.txt'}", flush=True)
        return directory
    except Exception as exc:
        bundle["error"] = str(exc)
        save(directory / "result.json", bundle)
        raise


def main():
    parser = argparse.ArgumentParser(description="Генератор сценариев киберучений — базовый прототип")
    parser.add_argument("--check", action="store_true", help="только проверить Ollama")
    parser.add_argument("--plan-only", action="store_true", help="построить план без Ollama")
    parser.add_argument("--input", default=str(ROOT / "examples/office.json"))
    parser.add_argument("--model", default="qwen2.5:3b")
    parser.add_argument("--host", default="http://127.0.0.1:11434")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    client = Ollama(args.model, args.host)
    try:
        if args.plan_only:
            case, _, catalog = load_case_and_catalog(args.input)
            print(" → ".join(plan_techniques(case.get("initial_facts", []),
                                            case.get("required_outcomes", []), catalog)))
            return 0
        models = client.models()
        names = [m["name"] for m in models]
        print("Ollama доступна. Модели:", ", ".join(names), flush=True)
        if args.model not in names:
            raise ValueError(f"Сначала скачай модель: ollama pull {args.model}")
        if not args.check:
            generate(args, client)
    except (RuntimeError, ValueError, KeyError, OSError) as exc:
        print(f"ОШИБКА: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
