-- 1. Enable cryptographic hashing extension (for tamper-evident audit trail)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 2. Define strict enums for workflow states and RBAC roles
CREATE TYPE workflow_step AS ENUM (
    'DECON', 'INSPECT', 'ASSEMBLE', 'STERILIZE', 'STORE', 'DISPATCH', 'QUARANTINED'
);

CREATE TYPE staff_role AS ENUM (
    'CSSD_DECON_TECH', 'CSSD_PACK_TECH', 'CSSD_STERILIZER_OP', 'CSSD_SUPERVISOR', 'OR_RUNNER'
);

-- 3. Staff / Operators table (RBAC)
CREATE TABLE staff_operators (
    operator_id VARCHAR(32) PRIMARY KEY,
    full_name TEXT NOT NULL,
    role staff_role NOT NULL,
    badge_pin_hash TEXT NOT NULL,
    active BOOLEAN DEFAULT TRUE
);

-- 4. Master Surgical Tray Registry
CREATE TABLE surgical_trays (
    tray_id VARCHAR(32) PRIMARY KEY,
    tray_name TEXT NOT NULL,
    department TEXT NOT NULL,
    requires_bi_release BOOLEAN DEFAULT FALSE
);

-- 5. Active Reprocessing Cycles
CREATE TABLE tray_cycles (
    cycle_uid UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tray_id VARCHAR(32) NOT NULL REFERENCES surgical_trays(tray_id),
    current_state workflow_step NOT NULL DEFAULT 'DECON',
    is_urgent BOOLEAN NOT NULL DEFAULT FALSE,
    has_failed_check BOOLEAN NOT NULL DEFAULT FALSE,
    bi_status VARCHAR(16) NOT NULL DEFAULT 'NOT_REQUIRED' 
        CHECK (bi_status IN ('NOT_REQUIRED', 'PENDING', 'NEGATIVE', 'POSITIVE')),
    sterilizer_load_id VARCHAR(32),
    release_blocked BOOLEAN GENERATED ALWAYS AS (
        current_state <> 'STORE' 
        OR has_failed_check = TRUE 
        OR bi_status IN ('PENDING', 'POSITIVE')
    ) STORED,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    dispatched_at TIMESTAMPTZ
);

-- 6. Immutable, Hash-Chained Audit Step Events
CREATE TABLE audit_step_events (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cycle_uid UUID NOT NULL REFERENCES tray_cycles(cycle_uid),
    step_name workflow_step NOT NULL,
    operator_id VARCHAR(32) NOT NULL REFERENCES staff_operators(operator_id),
    equipment_id VARCHAR(32),
    evidence_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(8) NOT NULL CHECK (status IN ('PASS', 'FAIL')),
    prev_event_hash TEXT NOT NULL DEFAULT 'GENESIS',
    event_hash TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (cycle_uid, step_name, status)
);

-- 7. HARD INTERLOCK TRIGGER: Enforce step order, RBAC, and tamper-evident hashing
CREATE OR REPLACE FUNCTION enforce_tray_workflow()
RETURNS TRIGGER AS $$
DECLARE
    v_role staff_role;
    v_cycle RECORD;
    v_last_hash TEXT;
    v_expected_prev workflow_step;
BEGIN
    SELECT role INTO v_role FROM staff_operators WHERE operator_id = NEW.operator_id AND active = TRUE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'RBAC_ERROR: Unknown or inactive operator %', NEW.operator_id;
    END IF;

    IF v_role <> 'CSSD_SUPERVISOR' THEN
        IF (NEW.step_name = 'DECON' AND v_role <> 'CSSD_DECON_TECH') OR
           (NEW.step_name IN ('INSPECT', 'ASSEMBLE') AND v_role <> 'CSSD_PACK_TECH') OR
           (NEW.step_name = 'STERILIZE' AND v_role <> 'CSSD_STERILIZER_OP') OR
           (NEW.step_name = 'DISPATCH' AND v_role <> 'OR_RUNNER') THEN
            RAISE EXCEPTION 'RBAC_ERROR: Role % is not authorized for step %', v_role, NEW.step_name;
        END IF;
    END IF;

    SELECT * INTO v_cycle FROM tray_cycles WHERE cycle_uid = NEW.cycle_uid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'STATE_ERROR: Cycle % does not exist', NEW.cycle_uid;
    END IF;

    IF v_cycle.current_state = 'QUARANTINED' THEN
        RAISE EXCEPTION 'BLOCKED: Tray cycle is QUARANTINED and cannot advance';
    END IF;

    v_expected_prev := CASE NEW.step_name
        WHEN 'DECON' THEN NULL
        WHEN 'INSPECT' THEN 'DECON'::workflow_step
        WHEN 'ASSEMBLE' THEN 'INSPECT'::workflow_step
        WHEN 'STERILIZE' THEN 'ASSEMBLE'::workflow_step
        WHEN 'STORE' THEN 'STERILIZE'::workflow_step
        WHEN 'DISPATCH' THEN 'STORE'::workflow_step
        ELSE NULL
    END;

    IF v_expected_prev IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM audit_step_events 
            WHERE cycle_uid = NEW.cycle_uid AND step_name = v_expected_prev AND status = 'PASS'
        ) THEN
            RAISE EXCEPTION 'INTERLOCK_ERROR: Cannot record % before % has a PASS record', NEW.step_name, v_expected_prev;
        END IF;
    END IF;

    IF NEW.step_name = 'DISPATCH' AND v_cycle.release_blocked = TRUE THEN
        RAISE EXCEPTION 'DISPATCH_BLOCKED: Tray failed checks, has pending BI, or is not in STORE';
    END IF;

    SELECT COALESCE(event_hash, 'GENESIS') INTO v_last_hash
    FROM audit_step_events WHERE cycle_uid = NEW.cycle_uid
    ORDER BY recorded_at DESC LIMIT 1;

    NEW.prev_event_hash := COALESCE(v_last_hash, 'GENESIS');
    NEW.event_hash := encode(digest(
        NEW.cycle_uid::text || NEW.step_name::text || NEW.operator_id || NEW.status || NEW.prev_event_hash,
        'sha256'
    ), 'hex');

    IF NEW.status = 'FAIL' THEN
        UPDATE tray_cycles 
        SET has_failed_check = TRUE, current_state = 'QUARANTINED' 
        WHERE cycle_uid = NEW.cycle_uid;
    ELSE
        UPDATE tray_cycles 
        SET current_state = NEW.step_name,
            dispatched_at = CASE WHEN NEW.step_name = 'DISPATCH' THEN NOW() ELSE dispatched_at END
        WHERE cycle_uid = NEW.cycle_uid;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_enforce_tray_workflow
BEFORE INSERT ON audit_step_events
FOR EACH ROW EXECUTE FUNCTION enforce_tray_workflow();

-- 8. Enable Data API access policies for your upcoming web/mobile app
ALTER TABLE staff_operators ENABLE ROW LEVEL SECURITY;
ALTER TABLE surgical_trays ENABLE ROW LEVEL SECURITY;
ALTER TABLE tray_cycles ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_step_events ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow API access staff" ON staff_operators FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "Allow API access trays" ON surgical_trays FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "Allow API access cycles" ON tray_cycles FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "Allow API access events" ON audit_step_events FOR ALL USING (true) WITH CHECK (true);

-- 9. Seed Sample Staff & Surgical Trays
INSERT INTO staff_operators (operator_id, full_name, role, badge_pin_hash) VALUES
('OP-101', 'Amina Patel', 'CSSD_DECON_TECH', '1111'),
('OP-102', 'David Chen', 'CSSD_PACK_TECH', '2222'),
('OP-103', 'Marcus Vance', 'CSSD_STERILIZER_OP', '3333'),
('OP-104', 'Priya Nair', 'CSSD_SUPERVISOR', '4444'),
('OP-105', 'Lucas Meyer', 'OR_RUNNER', '5555');

INSERT INTO surgical_trays (tray_id, tray_name, department, requires_bi_release) VALUES
('TRAY-ORTHO-001', 'Total Knee Arthroplasty Set A', 'Orthopedics', TRUE),
('TRAY-GEN-002', 'Laparoscopic Cholecystectomy Basic', 'General Surgery', FALSE),
('TRAY-NEURO-003', 'Craniotomy Micro-Instrument Set', 'Neurosurgery', TRUE),
('TRAY-CARD-004', 'Coronary Bypass Vascular Tray', 'Cardiothoracic', TRUE),
('TRAY-ORTHO-005', 'Spinal Fusion Pedicle Screw Set', 'Orthopedics', TRUE),
('TRAY-GEN-006', 'Appendectomy & Hernia Basic Tray', 'General Surgery', FALSE),
('TRAY-OBGYN-007', 'Cesarean Section Emergency Pack', 'OB/GYN', FALSE),
('TRAY-OPHTH-008', 'Cataract Phacoemulsification Micro-Tray', 'Ophthalmology', TRUE),
('TRAY-ENT-009', 'Endoscopic Sinus Surgery Set', 'ENT', FALSE),
('TRAY-UROL-010', 'Cystoscopy & Transurethral Tray', 'Urology', FALSE),
('TRAY-TRAUMA-011', 'External Fixator Trauma Set B', 'Trauma & ER', TRUE),
('TRAY-PEDS-012', 'Pediatric Laparoscopic Set', 'Pediatrics', FALSE)
ON CONFLICT (tray_id) DO NOTHING;
