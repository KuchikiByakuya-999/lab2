-- Запросы

-- 21)
-- Вывести отделы, сотрудники которых управляют активами, подверженными рискам, 
-- вероятность эксплуатации которых строго больше максимальной вероятности эксплуатации рисков 
-- на активах типа 'Сетевое обор.'
SELECT d.name, d.description 
FROM department d
WHERE d.department_id IN (
    SELECT e.department_id 
    FROM employee e
    WHERE e.employee_id IN (
        SELECT ia.employee_id 
        FROM information_asset ia 
        WHERE ia.asset_id IN (
            SELECT av.asset_id 
            FROM asset_vulnerability av 
            WHERE av.vulnerability_id IN (
                SELECT vr.vulnerability_id 
                FROM vulnerability_risk vr 
                JOIN risk r ON vr.risk_id = r.risk_id 
                WHERE r.exploit_probability > (
                    SELECT MAX(r2.exploit_probability)
                    FROM risk r2
                    JOIN vulnerability_risk vr2 ON r2.risk_id = vr2.risk_id
                    JOIN asset_vulnerability av2 ON vr2.vulnerability_id = av2.vulnerability_id
                    JOIN information_asset ia2 ON av2.asset_id = ia2.asset_id
                    WHERE ia2.asset_type = 'Сетевое обор.'
                )
            )
        )
    )
);

-- 22)
-- Найти категории уязвимостей, среднее время существования которых (от обнаружения до закрытия) 
-- превышает время закрытия абсолютно всех уязвимостей 'Критического' уровня
SELECT vc.name, vc.description
FROM vulnerability_category vc
WHERE vc.category_id IN (
    SELECT v.category_id
    FROM vulnerability v
    WHERE v.resolved_at IS NOT NULL
    GROUP BY v.category_id
    HAVING AVG(v.resolved_at - v.detected_at) > ALL (
        SELECT (v2.resolved_at - v2.detected_at)
        FROM vulnerability v2
        JOIN criticality_level cl ON v2.criticality_id = cl.criticality_id
        WHERE cl.name = 'Критический' AND v2.resolved_at IS NOT NULL
    )
);

-- 23)
-- Выявить информационные активы, у которых зафиксированы инциденты от 'Внешних' угроз, 
-- но только при условии, что общее число уязвимостей на этом активе выше среднего по всей инфраструктуре
SELECT ia.asset_id, ia.name, ia.ip_address
FROM information_asset ia
WHERE EXISTS (
    SELECT 1 
    FROM incident_vulnerability iv
    JOIN incident i ON iv.incident_id = i.incident_id
    JOIN asset_vulnerability av ON iv.vulnerability_id = av.vulnerability_id
    JOIN vulnerability_risk vr ON av.vulnerability_id = vr.vulnerability_id
    JOIN threat_risk tr ON vr.risk_id = tr.risk_id
    JOIN threat t ON tr.threat_id = t.threat_id
    WHERE av.asset_id = ia.asset_id AND t.threat_type = 'Внешняя'
)
AND (
    SELECT COUNT(*) 
    FROM asset_vulnerability av2 
    WHERE av2.asset_id = ia.asset_id
) > (
    SELECT AVG(vuln_count)
    FROM (
        SELECT COUNT(*) as vuln_count
        FROM asset_vulnerability
        GROUP BY asset_id
    ) AS avg_vulns
);

-- 24)
-- Определить инструменты сканирования, которые находили уязвимости, 
-- ни разу не приводившие к инцидентам и не имеющие ни одной назначенной меры по устранению
SELECT DISTINCT s.tool, s.scan_date
FROM scanning s
WHERE EXISTS (
    SELECT 1
    FROM information_asset ia
    WHERE ia.employee_id = s.employee_id
    AND ia.asset_id IN (
        SELECT av.asset_id
        FROM asset_vulnerability av
        WHERE av.vulnerability_id NOT IN (
            SELECT iv.vulnerability_id 
            FROM incident_vulnerability iv
        )
        AND av.vulnerability_id NOT IN (
            SELECT r.vulnerability_id 
            FROM remediation r
        )
    )
);

-- 25)
-- Вывести сотрудников, чьи подконтрольные активы генерируют суммарный риск, 
-- превышающий самый высокий уровень риска от любого единичного инцидента в базе
SELECT e.last_name, e.first_name, e.position
FROM employee e
WHERE e.employee_id IN (
    SELECT ia.employee_id
    FROM information_asset ia
    JOIN asset_vulnerability av ON ia.asset_id = av.asset_id
    JOIN vulnerability_risk vr ON av.vulnerability_id = vr.vulnerability_id
    JOIN risk r ON vr.risk_id = r.risk_id
    GROUP BY ia.employee_id
    HAVING SUM(r.total_score) > (
        SELECT MAX(incident_risk)
        FROM (
            SELECT iv2.incident_id, SUM(r2.total_score) AS incident_risk
            FROM incident_vulnerability iv2
            JOIN vulnerability_risk vr2 ON iv2.vulnerability_id = vr2.vulnerability_id
            JOIN risk r2 ON vr2.risk_id = r2.risk_id
            GROUP BY iv2.incident_id
        ) AS max_incident
    )
);

-- 26)
-- Найти угрозы, которые спровоцировали уязвимости, вылившиеся в инциденты, 
-- расследованием которых занимались сотрудники из более чем одного уникального отдела
SELECT t.name, t.threat_type
FROM threat t
WHERE t.threat_id IN (
    SELECT tr.threat_id
    FROM threat_risk tr
    JOIN vulnerability_risk vr ON tr.risk_id = vr.risk_id
    JOIN incident_vulnerability iv ON vr.vulnerability_id = iv.vulnerability_id
    JOIN incident i ON iv.incident_id = i.incident_id
    JOIN employee e ON i.employee_id = e.employee_id
    GROUP BY tr.threat_id
    HAVING COUNT(DISTINCT e.department_id) > 1
);

-- 27)
-- Показать задачи по устранению (remediation), выполнение которых заняло больше времени, 
-- чем в среднем тратит на устранение весь 'Отдел информационной безопасности'
SELECT r.name, r.started_at, r.completed_at
FROM remediation r
WHERE (r.completed_at - r.started_at) > (
    SELECT AVG(r2.completed_at - r2.started_at)
    FROM remediation r2
    WHERE r2.employee_id IN (
        SELECT e.employee_id
        FROM employee e
        JOIN department d ON e.department_id = d.department_id
        WHERE d.name = 'Отдел информационной безопасности'
    )
    AND r2.completed_at IS NOT NULL
)
AND r.completed_at IS NOT NULL;

-- 28)
-- Найти сотрудников, нанятых после обнаружения самой первой уязвимости в компании, 
-- на чьих текущих активах нет ни одной незакрытой критической уязвимости
SELECT e.last_name, e.hire_date
FROM employee e
WHERE e.hire_date > (
    SELECT MIN(detected_at) FROM vulnerability
)
AND EXISTS (
    SELECT 1 
    FROM information_asset ia 
    WHERE ia.employee_id = e.employee_id
)
AND NOT EXISTS (
    SELECT 1
    FROM information_asset ia2
    JOIN asset_vulnerability av ON ia2.asset_id = av.asset_id
    JOIN vulnerability v ON av.vulnerability_id = v.vulnerability_id
    WHERE ia2.employee_id = e.employee_id
    AND v.resolved_at IS NULL
    AND v.criticality_id IN (
        SELECT criticality_id FROM criticality_level WHERE score = 5
    )
);

-- 29)
-- Системы обнаружения (источники инцидентов), выявившие больше уязвимостей, 
-- чем в среднем находит любой автоматизированный инструмент при штатном сканировании
SELECT i.detection_source, COUNT(iv.vulnerability_id) AS vulns_found
FROM incident i
JOIN incident_vulnerability iv ON i.incident_id = iv.incident_id
GROUP BY i.detection_source
HAVING COUNT(iv.vulnerability_id) > (
    SELECT AVG(scan_vulns)
    FROM (
        SELECT SUM(vuln_count) AS scan_vulns
        FROM scanning
        GROUP BY tool
    ) AS scan_stats
);

-- 30)
-- Уязвимости, привязанные к нескольким активам одновременно, где хотя бы один из 
-- этих активов был введен в эксплуатацию в тот же год, когда уязвимость была обнаружена
SELECT v.name, v.detected_at
FROM vulnerability v
WHERE v.vulnerability_id IN (
    SELECT av.vulnerability_id
    FROM asset_vulnerability av
    GROUP BY av.vulnerability_id
    HAVING COUNT(av.asset_id) > 1
)
AND EXISTS (
    SELECT 1
    FROM asset_vulnerability av2
    JOIN information_asset ia ON av2.asset_id = ia.asset_id
    WHERE av2.vulnerability_id = v.vulnerability_id
    AND EXTRACT(YEAR FROM ia.commissioned_at) = EXTRACT(YEAR FROM v.detected_at)
);


-- ФУНКЦИИ

-- 8)
-- Счётчик: расчет количества незакрытых критических уязвимостей на всех активах конкретного сотрудника
CREATE OR REPLACE FUNCTION fn_count_unresolved_critical_for_employee(
    p_employee_id INTEGER
) RETURNS INTEGER AS $$
DECLARE
    v_critical_count INTEGER;
BEGIN
    SELECT COUNT(DISTINCT v.vulnerability_id) INTO v_critical_count
    FROM information_asset ia
    JOIN asset_vulnerability av ON ia.asset_id = av.asset_id
    JOIN vulnerability v ON av.vulnerability_id = v.vulnerability_id
    JOIN criticality_level cl ON v.criticality_id = cl.criticality_id
    WHERE ia.employee_id = p_employee_id
      AND v.resolved_at IS NULL
      AND cl.score = 5;

    RETURN v_critical_count;
END;
$$ LANGUAGE plpgsql STABLE;

-- 9)
-- Проверка ответственных: имеет ли право сотрудник устранять уязвимость (он либо владелец актива, либо из ИБ)
CREATE OR REPLACE FUNCTION fn_validate_remediation_access(
    p_employee_id INTEGER,
    p_vulnerability_id INTEGER
) RETURNS BOOLEAN AS $$
DECLARE
    v_has_access BOOLEAN;
BEGIN
    SELECT EXISTS (
        SELECT 1 
        FROM employee e
        JOIN department d ON e.department_id = d.department_id
        LEFT JOIN information_asset ia ON ia.employee_id = e.employee_id
        LEFT JOIN asset_vulnerability av ON av.asset_id = ia.asset_id
        WHERE e.employee_id = p_employee_id
        AND (d.name = 'Отдел информационной безопасности' OR av.vulnerability_id = p_vulnerability_id)
    ) INTO v_has_access;

    RETURN v_has_access;
END;
$$ LANGUAGE plpgsql STABLE;

-- 10)
-- Проверка статуса: возвращает TRUE, если все меры по устранению (remediation), связанные с инцидентом, выполнены
CREATE OR REPLACE FUNCTION fn_check_all_incident_remediations_done(
    p_incident_id INTEGER
) RETURNS BOOLEAN AS $$
DECLARE
    v_all_done BOOLEAN;
BEGIN
    SELECT NOT EXISTS (
        SELECT 1
        FROM incident_vulnerability iv
        JOIN remediation r ON iv.vulnerability_id = r.vulnerability_id
        WHERE iv.incident_id = p_incident_id
          AND r.status != 'Выполнено'
    ) INTO v_all_done;

    RETURN v_all_done;
END;
$$ LANGUAGE plpgsql STABLE;


-- ТРИГГЕРЫ

-- 8)
-- Проверка ответственных: предотвращение назначения инцидента на сотрудника, у которого уже более 2 незакрытых
CREATE OR REPLACE FUNCTION fn_trg_prevent_incident_overload()
RETURNS TRIGGER AS $$
DECLARE
    v_active_incidents INTEGER;
BEGIN
    IF NEW.employee_id IS NOT NULL THEN
        SELECT COUNT(*) INTO v_active_incidents
        FROM incident
        WHERE employee_id = NEW.employee_id AND closed_at IS NULL;
        
        IF v_active_incidents >= 2 THEN
            RAISE EXCEPTION 'Отказ в назначении: у сотрудника (ID %) уже есть % открытых инцидентов в работе.', NEW.employee_id, v_active_incidents;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_prevent_incident_overload
BEFORE INSERT OR UPDATE OF employee_id ON incident
FOR EACH ROW
EXECUTE FUNCTION fn_trg_prevent_incident_overload();

-- 9)
-- Строгая валидация прав доступа при создании меры по устранению (remediation) через функцию fn_validate_remediation_access
CREATE OR REPLACE FUNCTION fn_trg_verify_remediation_creator()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.employee_id IS NOT NULL THEN
        IF NOT fn_validate_remediation_access(NEW.employee_id, NEW.vulnerability_id) THEN
            RAISE EXCEPTION 'Сотрудник (ID %) не имеет прав на устранение уязвимости (ID %): он не является владельцем актива и не состоит в отделе ИБ.', NEW.employee_id, NEW.vulnerability_id;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_verify_remediation_creator
BEFORE INSERT OR UPDATE OF employee_id ON remediation
FOR EACH ROW
EXECUTE FUNCTION fn_trg_verify_remediation_creator();

-- 10)
-- Каскадная автоматизация фиксации дат закрытия: при завершении remediation автоматически закрывать связанные инциденты
CREATE OR REPLACE FUNCTION fn_trg_cascade_close_incident()
RETURNS TRIGGER AS $$
DECLARE
    v_incident_record RECORD;
BEGIN
    -- Если мера переведена в 'Выполнено'
    IF NEW.status = 'Выполнено' AND OLD.status != 'Выполнено' THEN
        -- Задаем дату выполнения
        NEW.completed_at := CURRENT_DATE;
        
        -- Ищем все инциденты, связанные с этой уязвимостью
        FOR v_incident_record IN 
            SELECT incident_id 
            FROM incident_vulnerability 
            WHERE vulnerability_id = NEW.vulnerability_id
        LOOP
            -- Проверяем через функцию, все ли меры по этому инциденту теперь закрыты
            IF fn_check_all_incident_remediations_done(v_incident_record.incident_id) THEN
                UPDATE incident
                SET status = 'Закрыт', closed_at = CURRENT_DATE
                WHERE incident_id = v_incident_record.incident_id AND closed_at IS NULL;
            END IF;
        END LOOP;
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_cascade_close_incident
BEFORE UPDATE OF status ON remediation
FOR EACH ROW
EXECUTE FUNCTION fn_trg_cascade_close_incident();