"""Явные учебные предпосылки и эффекты; это правила проекта, не спецификация MITRE."""
from collections import deque

FACTS = {
    "recipient_address_known": "Известен адрес получателя",
    "email_delivery_available": "Возможно доставить письмо получателю",
    "local_documents_exist": "На рабочей станции есть учебные документы",
    "user_can_read_documents": "Пользователь может читать эти документы",
    "user_can_modify_documents": "Пользователь может изменять эти документы",
    "attachment_delivered": "Вредоносное вложение доставлено",
    "link_delivered": "Фишинговая ссылка доставлена",
    "code_execution": "Код выполняется с правами пользователя рабочей станции",
    "credentials_available": "Злоумышленнику известны действующие учётные данные",
    "authenticated_session": "Злоумышленник вошёл под действующей учётной записью",
    "accounts_discovered": "Обнаружены имена учётных записей",
    "files_discovered": "Найдены целевые локальные документы",
    "data_collected": "Собраны копии локальных данных",
    "documents_unavailable": "Целевые документы стали недоступны",
}


def plan_techniques(initial_facts, required_outcomes, catalog, max_steps=6):
    """Кратчайший допустимый план в ограниченной монотонной модели фактов.

    Перебираются состояния, а не заранее прописанные цепочки техник.
    Порядок справочника разрешает равенство нескольких кратчайших планов.
    Невозможная цель не заменяется приблизительно похожим сценарием.
    """
    initial, goals = frozenset(initial_facts), set(required_outcomes)
    if not goals:
        raise ValueError("Для планирования укажи required_outcomes во входном задании.")
    if goals <= initial:
        raise ValueError("Конечные результаты уже заданы в initial_facts: атака не требуется.")
    queue = deque([(initial, [])])
    visited = {initial}
    while queue:
        state, path = queue.popleft()
        if len(path) >= max_steps:
            continue
        for identifier, tech in catalog.items():
            required, provided = set(tech['requires']), set(tech['provides'])
            if not required <= state or provided <= state:
                continue
            following = state | provided
            if following in visited:
                continue
            extended = path + [identifier]
            if goals <= following:
                return extended
            visited.add(following)
            queue.append((following, extended))
    raise ValueError("Цель недостижима в текущем справочнике и начальных условиях "
                     f"за {max_steps} этапов. Уточни задание или расширь правила; "
                     "добавлять отсутствующий доступ автоматически нельзя.")


def check_dependencies(attack, initial_facts, required_outcomes, catalog):
    """Проверяет достижимость по заявленной модели состояния, а не реальную атаку.

    Эффект применяется только у этапа с выполненными предпосылками и точным
    соответствием объявленных requires/provides контракту выбранной техники.
    Недопустимый этап не создаёт доступ для следующих этапов.
    """
    state = set(initial_facts)
    issues, trace = [], []

    def add(code, step, problem, recommendation):
        issues.append({"code": code, "step": step, "problem": problem,
                       "recommendation": recommendation})

    for position, step in enumerate(attack["steps"], 1):
        tech = catalog.get(step["technique_id"])
        before = sorted(state)
        valid = True
        if tech is None or "requires" not in tech or "provides" not in tech:
            add("unknown_contract", position, "Нет проверяемого контракта техники.",
                "Использовать технику из справочника с заданными предпосылками и эффектами.")
            valid = False
        else:
            required, provided = set(tech["requires"]), set(tech["provides"])
            declared_required = set(step.get("requires", []))
            declared_provided = set(step.get("provides", []))
            if declared_required != required or declared_provided != provided:
                add("contract_mismatch", position,
                    f"Объявленные предпосылки или эффекты {step['technique_id']} не соответствуют правилам проекта.",
                    "Исправить requires/provides или выбрать технику, соответствующую действию.")
                valid = False
            missing = required - state
            if missing:
                names = "; ".join(FACTS.get(f, f) for f in sorted(missing))
                add("missing_prerequisite", position, f"Не обоснованы предпосылки: {names}.",
                    "Добавить обоснованный предшествующий этап или уточнить исходные условия учения.")
                valid = False
            if valid:
                state.update(provided)
        trace.append({"step": position, "technique_id": step["technique_id"],
                      "applied": valid, "before": before, "after": sorted(state)})
    missing_outcomes = set(required_outcomes) - state
    if missing_outcomes:
        add("goal_not_reached", 0,
            "В модели состояния не достигнуты требуемые результаты: "
            + "; ".join(FACTS.get(f, f) for f in sorted(missing_outcomes)) + ".",
            "Довести цепочку до заданной цели, сохранив обоснованные предпосылки.")
    if not required_outcomes:
        add("goal_not_specified", 0, "Не заданы проверяемые конечные результаты учения.",
            "Заполнить required_outcomes во входном задании; цель в свободном тексте проверить вручную.")
    return {"issues": issues, "trace": trace, "final_facts": sorted(state),
            "required_outcomes": list(required_outcomes),
            "goal_reached": bool(required_outcomes) and not missing_outcomes}


def assessment_status(rule_issues, review):
    if not review:
        return "not_reviewed"
    if rule_issues:
        return "requires_revision"
    # Отрицательное заключение LLM — сигнал для человека, не доказанная ошибка.
    # Сохраняем его полностью, но не приравниваем к нарушению правил состояния.
    if review["issues"] or any(x != "pass" for x in review["checks"].values()):
        return "needs_manual_review"
    return "no_issues_detected"
