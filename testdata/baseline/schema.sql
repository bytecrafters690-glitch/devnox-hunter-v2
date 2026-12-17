--
-- PostgreSQL database dump
--

\restrict 4dLgt1TMQ1yQJozaGrTUwGBd6NtXao8lMfzbqhulnEtZ8jQab2oyY4DDpVbqoIu

-- Dumped from database version 16.14
-- Dumped by pg_dump version 16.14

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: set_updated_at(); Type: FUNCTION; Schema: public; Owner: artex
--

CREATE FUNCTION public.set_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$;


ALTER FUNCTION public.set_updated_at() OWNER TO artex;

--
-- Name: stop_deleted_conversation_retest(); Type: FUNCTION; Schema: public; Owner: artex
--

CREATE FUNCTION public.stop_deleted_conversation_retest() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE finding_retests SET status='stopped', error='retest session deleted', finished_at=now()
    WHERE conversation_id=OLD.id AND status IN ('pending','running');
    RETURN OLD;
END;
$$;


ALTER FUNCTION public.stop_deleted_conversation_retest() OWNER TO artex;

--
-- Name: sync_task_asset_links(); Type: FUNCTION; Schema: public; Owner: artex
--

CREATE FUNCTION public.sync_task_asset_links() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
    SELECT task.id, NEW.id, 'system', 'auto-associated during task execution'
    FROM unnest(NEW.task_ids) AS requested(task_id)
    JOIN tasks task ON task.id=requested.task_id AND task.deleted_at IS NULL
    ON CONFLICT (task_id, asset_id) DO NOTHING;

    DELETE FROM task_asset_links link
    WHERE link.asset_id=NEW.id
      AND NOT (link.task_id=ANY(NEW.task_ids));
    RETURN NEW;
END;
$$;


ALTER FUNCTION public.sync_task_asset_links() OWNER TO artex;

--
-- Name: try_inet(text); Type: FUNCTION; Schema: public; Owner: artex
--

CREATE FUNCTION public.try_inet(value text) RETURNS inet
    LANGUAGE plpgsql IMMUTABLE STRICT
    AS $$
BEGIN
    RETURN value::inet;
EXCEPTION WHEN others THEN
    RETURN NULL;
END;
$$;


ALTER FUNCTION public.try_inet(value text) OWNER TO artex;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: activity; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.activity (
    id bigint NOT NULL,
    exploration_id bigint NOT NULL,
    node_id bigint,
    worker text,
    kind text,
    tool text,
    tool_use_id text,
    is_error boolean DEFAULT false NOT NULL,
    summary text,
    detail text,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    input_tokens integer,
    output_tokens integer,
    cache_read_tokens integer,
    cache_write_tokens integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    main_seg integer
);


ALTER TABLE public.activity OWNER TO artex;

--
-- Name: activity_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.activity_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.activity_id_seq OWNER TO artex;

--
-- Name: activity_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.activity_id_seq OWNED BY public.activity.id;


--
-- Name: activity_outbox; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.activity_outbox (
    id bigint NOT NULL,
    exploration_id bigint NOT NULL,
    payload jsonb NOT NULL,
    last_error text,
    attempts integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.activity_outbox OWNER TO artex;

--
-- Name: activity_outbox_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.activity_outbox_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.activity_outbox_id_seq OWNER TO artex;

--
-- Name: activity_outbox_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.activity_outbox_id_seq OWNED BY public.activity_outbox.id;


--
-- Name: agent_prompt_vars; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.agent_prompt_vars (
    id bigint NOT NULL,
    agent_id bigint NOT NULL,
    var_name text NOT NULL,
    description text,
    example text,
    source text NOT NULL,
    CONSTRAINT agent_prompt_vars_source_check CHECK ((source = ANY (ARRAY['exploration'::text, 'runtime'::text, 'distilled'::text])))
);


ALTER TABLE public.agent_prompt_vars OWNER TO artex;

--
-- Name: agent_prompt_vars_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.agent_prompt_vars_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.agent_prompt_vars_id_seq OWNER TO artex;

--
-- Name: agent_prompt_vars_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.agent_prompt_vars_id_seq OWNED BY public.agent_prompt_vars.id;


--
-- Name: agent_prompts; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.agent_prompts (
    id bigint NOT NULL,
    agent_id bigint NOT NULL,
    version integer NOT NULL,
    template_text text NOT NULL,
    note text,
    updated_by text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.agent_prompts OWNER TO artex;

--
-- Name: agent_prompts_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.agent_prompts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.agent_prompts_id_seq OWNER TO artex;

--
-- Name: agent_prompts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.agent_prompts_id_seq OWNED BY public.agent_prompts.id;


--
-- Name: agent_skill_visibility; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.agent_skill_visibility (
    agent_id bigint NOT NULL,
    skill_name text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.agent_skill_visibility OWNER TO artex;

--
-- Name: agent_triggers; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.agent_triggers (
    id bigint NOT NULL,
    agent_key text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    interval_sec integer DEFAULT 0 NOT NULL,
    on_finding boolean DEFAULT false NOT NULL,
    on_goal_met boolean DEFAULT false NOT NULL,
    on_task_timeout boolean DEFAULT false NOT NULL,
    on_tool_call boolean DEFAULT false NOT NULL,
    on_task_create boolean DEFAULT false NOT NULL,
    interval_message text DEFAULT ''::text NOT NULL,
    finding_message text DEFAULT ''::text NOT NULL,
    goal_message text DEFAULT ''::text NOT NULL,
    task_timeout_message text DEFAULT ''::text NOT NULL,
    tool_call_message text DEFAULT ''::text NOT NULL,
    task_create_message text DEFAULT ''::text NOT NULL,
    tool_names text DEFAULT ''::text NOT NULL,
    last_fire timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.agent_triggers OWNER TO artex;

--
-- Name: agent_triggers_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.agent_triggers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.agent_triggers_id_seq OWNER TO artex;

--
-- Name: agent_triggers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.agent_triggers_id_seq OWNED BY public.agent_triggers.id;


--
-- Name: agent_visibility; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.agent_visibility (
    agent_id bigint NOT NULL,
    resource_kind text NOT NULL,
    resource_id bigint NOT NULL,
    mcp_tool_name text DEFAULT ''::text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT agent_visibility_resource_kind_check CHECK ((resource_kind = 'mcp'::text))
);


ALTER TABLE public.agent_visibility OWNER TO artex;

--
-- Name: agents; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.agents (
    id bigint NOT NULL,
    key text NOT NULL,
    name text NOT NULL,
    description text,
    role text NOT NULL,
    builtin boolean DEFAULT true NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    llm_profile_id bigint,
    current_prompt_id bigint,
    max_turns integer DEFAULT 0 NOT NULL,
    run_seconds integer DEFAULT 1200 NOT NULL,
    web_search boolean DEFAULT false NOT NULL,
    interactive_shell boolean DEFAULT false NOT NULL,
    wrapup_prompt text DEFAULT ''::text NOT NULL,
    wrapup_max_turns integer DEFAULT 0 NOT NULL,
    task_timeout_wrapup_prompt text DEFAULT ''::text NOT NULL,
    task_timeout_wrapup_max_turns integer DEFAULT 0 NOT NULL,
    trigger_run_mode text DEFAULT 'serial'::text NOT NULL,
    trigger_merge_mode text DEFAULT 'all'::text NOT NULL,
    trigger_max_parallel integer DEFAULT 5 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT agents_key_check CHECK ((key ~ '^[a-z][a-z0-9_]*$'::text)),
    CONSTRAINT agents_role_ck CHECK ((role = ANY (ARRAY['goals'::text, 'main'::text, 'planner'::text, 'worker'::text, 'assistant'::text]))),
    CONSTRAINT agents_trigger_merge_mode_check CHECK ((trigger_merge_mode = ANY (ARRAY['by_task'::text, 'all'::text, 'none'::text]))),
    CONSTRAINT agents_trigger_run_mode_check CHECK ((trigger_run_mode = ANY (ARRAY['serial'::text, 'parallel'::text])))
);


ALTER TABLE public.agents OWNER TO artex;

--
-- Name: agents_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.agents_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.agents_id_seq OWNER TO artex;

--
-- Name: agents_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.agents_id_seq OWNED BY public.agents.id;


--
-- Name: asset_intercept_rules; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.asset_intercept_rules (
    id bigint NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    kind text NOT NULL,
    pattern text NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    builtin boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT asset_intercept_rules_kind_check CHECK ((kind = ANY (ARRAY['exact_domain'::text, 'exact_ip'::text, 'exact_url'::text, 'fuzzy_domain'::text, 'fuzzy_ip'::text, 'fuzzy_url'::text, 'cidr'::text])))
);


ALTER TABLE public.asset_intercept_rules OWNER TO artex;

--
-- Name: asset_intercept_rules_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.asset_intercept_rules_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.asset_intercept_rules_id_seq OWNER TO artex;

--
-- Name: asset_intercept_rules_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.asset_intercept_rules_id_seq OWNED BY public.asset_intercept_rules.id;


--
-- Name: assets; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.assets (
    id bigint NOT NULL,
    type text NOT NULL,
    company_id bigint,
    company_source text DEFAULT 'explicit'::text NOT NULL,
    task_ids bigint[] DEFAULT '{}'::bigint[] NOT NULL,
    domain text,
    root_domain text,
    ip text,
    c_segment cidr,
    port integer,
    icp text,
    bound_domains text[] DEFAULT '{}'::text[] NOT NULL,
    open_ports jsonb[] DEFAULT '{}'::jsonb[] NOT NULL,
    record_type text,
    record_value text[],
    bundle_id text,
    app_name text,
    category text,
    app_description text,
    app_icp text,
    url text,
    service_type text,
    service_name text,
    favicon_mmh3 text,
    status_code integer,
    content_length bigint,
    page_title text,
    technologies text[] DEFAULT '{}'::text[] NOT NULL,
    auth jsonb[] DEFAULT '{}'::jsonb[] NOT NULL,
    method text,
    params jsonb[] DEFAULT '{}'::jsonb[] NOT NULL,
    extra jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT assets_company_source_check CHECK ((company_source = ANY (ARRAY['explicit'::text, 'scope'::text]))),
    CONSTRAINT assets_port_check CHECK (((port >= 1) AND (port <= 65535))),
    CONSTRAINT assets_service_type_check CHECK ((service_type = ANY (ARRAY['http'::text, 'other'::text]))),
    CONSTRAINT assets_type_check CHECK ((type = ANY (ARRAY['root_domain'::text, 'ip'::text, 'subdomain'::text, 'app'::text, 'service'::text, 'endpoint'::text])))
);


ALTER TABLE public.assets OWNER TO artex;

--
-- Name: assets_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.assets_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.assets_id_seq OWNER TO artex;

--
-- Name: assets_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.assets_id_seq OWNED BY public.assets.id;


--
-- Name: attack_path_events; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.attack_path_events (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    path_id bigint,
    signature text DEFAULT ''::text NOT NULL,
    kind text NOT NULL,
    previous_state text DEFAULT ''::text NOT NULL,
    state text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.attack_path_events OWNER TO artex;

--
-- Name: attack_path_events_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.attack_path_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.attack_path_events_id_seq OWNER TO artex;

--
-- Name: attack_path_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.attack_path_events_id_seq OWNED BY public.attack_path_events.id;


--
-- Name: attack_paths; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.attack_paths (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    signature text NOT NULL,
    state text NOT NULL,
    confidence double precision DEFAULT 0 NOT NULL,
    risk double precision DEFAULT 0 NOT NULL,
    score_breakdown jsonb DEFAULT '{}'::jsonb NOT NULL,
    entry text DEFAULT ''::text NOT NULL,
    target text DEFAULT ''::text NOT NULL,
    hops integer DEFAULT 0 NOT NULL,
    findings bigint[] DEFAULT '{}'::bigint[] NOT NULL,
    steps jsonb DEFAULT '[]'::jsonb NOT NULL,
    evidence jsonb DEFAULT '[]'::jsonb NOT NULL,
    prerequisites jsonb DEFAULT '[]'::jsonb NOT NULL,
    missing_evidence jsonb DEFAULT '[]'::jsonb NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT attack_paths_confidence_check CHECK (((confidence >= (0)::double precision) AND (confidence <= (1)::double precision))),
    CONSTRAINT attack_paths_state_check CHECK ((state = ANY (ARRAY['hypothesized'::text, 'partially_validated'::text, 'validated'::text, 'rejected'::text, 'blocked'::text, 'unknown'::text])))
);


ALTER TABLE public.attack_paths OWNER TO artex;

--
-- Name: attack_paths_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.attack_paths_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.attack_paths_id_seq OWNER TO artex;

--
-- Name: attack_paths_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.attack_paths_id_seq OWNED BY public.attack_paths.id;


--
-- Name: browser_events; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.browser_events (
    id bigint NOT NULL,
    session_id uuid NOT NULL,
    seq bigint NOT NULL,
    type text NOT NULL,
    level text DEFAULT 'info'::text NOT NULL,
    phase text DEFAULT ''::text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamp with time zone NOT NULL
);


ALTER TABLE public.browser_events OWNER TO artex;

--
-- Name: browser_events_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.browser_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.browser_events_id_seq OWNER TO artex;

--
-- Name: browser_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.browser_events_id_seq OWNED BY public.browser_events.id;


--
-- Name: browser_sessions; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.browser_sessions (
    id uuid NOT NULL,
    task_id bigint NOT NULL,
    owner_user_id bigint NOT NULL,
    target_url text NOT NULL,
    mode text NOT NULL,
    status text NOT NULL,
    phase text DEFAULT ''::text NOT NULL,
    current_url text DEFAULT ''::text NOT NULL,
    current_title text DEFAULT ''::text NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    summary jsonb DEFAULT '{}'::jsonb NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    CONSTRAINT browser_sessions_mode_check CHECK ((mode = ANY (ARRAY['headless'::text, 'visible'::text]))),
    CONSTRAINT browser_sessions_status_check CHECK ((status = ANY (ARRAY['starting'::text, 'running'::text, 'completed'::text, 'failed'::text, 'cancelled'::text, 'interrupted'::text])))
);


ALTER TABLE public.browser_sessions OWNER TO artex;

--
-- Name: companies; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.companies (
    id bigint NOT NULL,
    name text NOT NULL,
    nkey text NOT NULL,
    logo text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    owner_user_id bigint
);


ALTER TABLE public.companies OWNER TO artex;

--
-- Name: companies_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.companies_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.companies_id_seq OWNER TO artex;

--
-- Name: companies_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.companies_id_seq OWNED BY public.companies.id;


--
-- Name: company_scope; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.company_scope (
    id bigint NOT NULL,
    company_id bigint NOT NULL,
    kind text NOT NULL,
    domain text,
    net cidr,
    value text,
    raw text NOT NULL,
    reason text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_company_scope_payload CHECK ((((kind = 'domain'::text) AND (domain IS NOT NULL) AND (net IS NULL) AND (value IS NULL)) OR ((kind = ANY (ARRAY['ip'::text, 'cidr'::text])) AND (domain IS NULL) AND (net IS NOT NULL) AND (value IS NULL)) OR ((kind = ANY (ARRAY['icp'::text, 'keyword'::text])) AND (domain IS NULL) AND (net IS NULL) AND (value IS NOT NULL)))),
    CONSTRAINT company_scope_kind_check CHECK ((kind = ANY (ARRAY['domain'::text, 'ip'::text, 'cidr'::text, 'icp'::text, 'keyword'::text])))
);


ALTER TABLE public.company_scope OWNER TO artex;

--
-- Name: company_scope_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.company_scope_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.company_scope_id_seq OWNER TO artex;

--
-- Name: company_scope_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.company_scope_id_seq OWNED BY public.company_scope.id;


--
-- Name: conversation_activities; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.conversation_activities (
    id bigint NOT NULL,
    conversation_id bigint NOT NULL,
    worker text,
    kind text,
    tool text,
    tool_use_id text,
    is_error boolean DEFAULT false NOT NULL,
    summary text,
    detail text,
    input_tokens integer,
    output_tokens integer,
    cache_read_tokens integer,
    cache_write_tokens integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.conversation_activities OWNER TO artex;

--
-- Name: conversation_activities_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.conversation_activities_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.conversation_activities_id_seq OWNER TO artex;

--
-- Name: conversation_activities_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.conversation_activities_id_seq OWNED BY public.conversation_activities.id;


--
-- Name: conversations; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.conversations (
    id bigint NOT NULL,
    agent_key text NOT NULL,
    title text DEFAULT ''::text NOT NULL,
    llm_profile_id bigint,
    pinned_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    target_gate boolean DEFAULT false NOT NULL,
    owner_user_id bigint
);


ALTER TABLE public.conversations OWNER TO artex;

--
-- Name: conversations_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.conversations_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.conversations_id_seq OWNER TO artex;

--
-- Name: conversations_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.conversations_id_seq OWNED BY public.conversations.id;


--
-- Name: coverage_ledger; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.coverage_ledger (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    surface text NOT NULL,
    risk_area text NOT NULL,
    outcome text NOT NULL,
    evidence text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    worker text DEFAULT ''::text NOT NULL,
    intent_id bigint,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT coverage_ledger_outcome_check CHECK ((outcome = ANY (ARRAY['reported'::text, 'no_issue_found'::text, 'ruled_out'::text, 'not_applicable'::text, 'needs_follow_up'::text])))
);


ALTER TABLE public.coverage_ledger OWNER TO artex;

--
-- Name: coverage_ledger_history; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.coverage_ledger_history (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    surface text NOT NULL,
    risk_area text NOT NULL,
    outcome text NOT NULL,
    evidence text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    worker text DEFAULT ''::text NOT NULL,
    intent_id bigint,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.coverage_ledger_history OWNER TO artex;

--
-- Name: coverage_ledger_history_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.coverage_ledger_history_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.coverage_ledger_history_id_seq OWNER TO artex;

--
-- Name: coverage_ledger_history_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.coverage_ledger_history_id_seq OWNED BY public.coverage_ledger_history.id;


--
-- Name: coverage_ledger_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.coverage_ledger_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.coverage_ledger_id_seq OWNER TO artex;

--
-- Name: coverage_ledger_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.coverage_ledger_id_seq OWNED BY public.coverage_ledger.id;


--
-- Name: detection_connectors; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.detection_connectors (
    id bigint NOT NULL,
    name text NOT NULL,
    kind text NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    capabilities jsonb DEFAULT '[]'::jsonb NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    credentials jsonb DEFAULT '{}'::jsonb NOT NULL,
    last_health_at timestamp with time zone,
    last_health_ok boolean,
    last_health_error text DEFAULT ''::text NOT NULL,
    CONSTRAINT detection_connectors_kind_check CHECK ((kind = ANY (ARRAY['siem'::text, 'edr'::text, 'xdr'::text, 'ids_ips'::text, 'waf'::text, 'firewall'::text, 'endpoint_log'::text, 'app_audit'::text, 'auth_log'::text, 'file_import'::text])))
);


ALTER TABLE public.detection_connectors OWNER TO artex;

--
-- Name: detection_connectors_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.detection_connectors_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.detection_connectors_id_seq OWNER TO artex;

--
-- Name: detection_connectors_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.detection_connectors_id_seq OWNED BY public.detection_connectors.id;


--
-- Name: detection_queries; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.detection_queries (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    connector_id bigint,
    connector_name text DEFAULT ''::text NOT NULL,
    scenario_id text DEFAULT ''::text NOT NULL,
    scenario_version text DEFAULT ''::text NOT NULL,
    window_start timestamp with time zone,
    window_end timestamp with time zone,
    state text NOT NULL,
    pages integer DEFAULT 0 NOT NULL,
    requests integer DEFAULT 0 NOT NULL,
    events integer DEFAULT 0 NOT NULL,
    truncated boolean DEFAULT false NOT NULL,
    duration_ms bigint DEFAULT 0 NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT detection_queries_state_check CHECK ((state = ANY (ARRAY['completed'::text, 'blocked'::text, 'failed'::text])))
);


ALTER TABLE public.detection_queries OWNER TO artex;

--
-- Name: detection_queries_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.detection_queries_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.detection_queries_id_seq OWNER TO artex;

--
-- Name: detection_queries_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.detection_queries_id_seq OWNED BY public.detection_queries.id;


--
-- Name: detection_runs; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.detection_runs (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    scenario_id text NOT NULL,
    technique text DEFAULT ''::text NOT NULL,
    connector_id bigint,
    connector_name text DEFAULT ''::text NOT NULL,
    status text NOT NULL,
    activity_run_id bigint,
    activity_ref text DEFAULT ''::text NOT NULL,
    expected jsonb DEFAULT '[]'::jsonb NOT NULL,
    observed jsonb DEFAULT '[]'::jsonb NOT NULL,
    missing jsonb DEFAULT '[]'::jsonb NOT NULL,
    evidence jsonb DEFAULT '{}'::jsonb NOT NULL,
    latency_ms bigint,
    confidence double precision DEFAULT 0 NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    scenario_version text DEFAULT ''::text NOT NULL,
    indicator_hits jsonb DEFAULT '[]'::jsonb NOT NULL,
    query_pages integer DEFAULT 0 NOT NULL,
    query_requests integer DEFAULT 0 NOT NULL,
    truncated boolean DEFAULT false NOT NULL,
    CONSTRAINT detection_runs_status_check CHECK ((status = ANY (ARRAY['detected'::text, 'partially_detected'::text, 'not_detected'::text, 'telemetry_missing'::text, 'integration_unavailable'::text, 'blocked'::text, 'failed'::text, 'inconclusive'::text])))
);


ALTER TABLE public.detection_runs OWNER TO artex;

--
-- Name: detection_runs_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.detection_runs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.detection_runs_id_seq OWNER TO artex;

--
-- Name: detection_runs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.detection_runs_id_seq OWNED BY public.detection_runs.id;


--
-- Name: diff_runs; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.diff_runs (
    id bigint NOT NULL,
    exploration_id bigint NOT NULL,
    task_id bigint,
    label text DEFAULT ''::text NOT NULL,
    request jsonb NOT NULL,
    identities jsonb NOT NULL,
    result jsonb NOT NULL,
    confidence double precision DEFAULT 0 NOT NULL,
    verdict text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.diff_runs OWNER TO artex;

--
-- Name: diff_runs_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.diff_runs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.diff_runs_id_seq OWNER TO artex;

--
-- Name: diff_runs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.diff_runs_id_seq OWNED BY public.diff_runs.id;


--
-- Name: epss_scores; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.epss_scores (
    cve text NOT NULL,
    score double precision NOT NULL,
    percentile double precision NOT NULL,
    score_date timestamp with time zone
);


ALTER TABLE public.epss_scores OWNER TO artex;

--
-- Name: epss_sync; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.epss_sync (
    id integer NOT NULL,
    model_version text DEFAULT ''::text NOT NULL,
    score_date timestamp with time zone,
    count integer DEFAULT 0 NOT NULL,
    last_attempt timestamp with time zone,
    last_success timestamp with time zone,
    last_error text DEFAULT ''::text NOT NULL,
    interval_seconds integer DEFAULT 18000 NOT NULL,
    CONSTRAINT epss_sync_id_check CHECK ((id = 1))
);


ALTER TABLE public.epss_sync OWNER TO artex;

--
-- Name: execution_campaigns; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.execution_campaigns (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    state text DEFAULT 'created'::text NOT NULL,
    mode text NOT NULL,
    strategy_version integer DEFAULT 0 NOT NULL,
    authorized_by text DEFAULT ''::text NOT NULL,
    authorized_at timestamp with time zone,
    limits jsonb DEFAULT '{}'::jsonb NOT NULL,
    usage jsonb DEFAULT '{}'::jsonb NOT NULL,
    pending_decision jsonb,
    current_run_id bigint,
    last_decision jsonb,
    stop_reason text DEFAULT ''::text NOT NULL,
    stop_limit text DEFAULT ''::text NOT NULL,
    last_error text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    ended_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT execution_campaigns_mode_check CHECK ((mode = ANY (ARRAY['supervised'::text, 'autonomous'::text]))),
    CONSTRAINT execution_campaigns_state_check CHECK ((state = ANY (ARRAY['created'::text, 'ready'::text, 'running'::text, 'waiting_approval'::text, 'paused'::text, 'stopping'::text, 'completed'::text, 'cancelled'::text, 'failed'::text, 'budget_exhausted'::text])))
);


ALTER TABLE public.execution_campaigns OWNER TO artex;

--
-- Name: execution_campaigns_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.execution_campaigns_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.execution_campaigns_id_seq OWNER TO artex;

--
-- Name: execution_campaigns_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.execution_campaigns_id_seq OWNED BY public.execution_campaigns.id;


--
-- Name: execution_checkpoints; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.execution_checkpoints (
    id bigint NOT NULL,
    campaign_id bigint NOT NULL,
    task_id bigint NOT NULL,
    state text NOT NULL,
    strategy_version integer DEFAULT 0 NOT NULL,
    usage jsonb DEFAULT '{}'::jsonb NOT NULL,
    last_decision jsonb,
    last_event_id bigint DEFAULT 0 NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.execution_checkpoints OWNER TO artex;

--
-- Name: execution_checkpoints_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.execution_checkpoints_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.execution_checkpoints_id_seq OWNER TO artex;

--
-- Name: execution_checkpoints_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.execution_checkpoints_id_seq OWNED BY public.execution_checkpoints.id;


--
-- Name: execution_events; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.execution_events (
    id bigint NOT NULL,
    campaign_id bigint NOT NULL,
    task_id bigint NOT NULL,
    kind text NOT NULL,
    strategy_version integer DEFAULT 0 NOT NULL,
    tool_id text DEFAULT ''::text NOT NULL,
    operation text DEFAULT ''::text NOT NULL,
    run_id bigint,
    outcome text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    detail jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.execution_events OWNER TO artex;

--
-- Name: execution_events_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.execution_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.execution_events_id_seq OWNER TO artex;

--
-- Name: execution_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.execution_events_id_seq OWNED BY public.execution_events.id;


--
-- Name: exploitdb_entries; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.exploitdb_entries (
    edb_id bigint NOT NULL,
    kind text DEFAULT 'exploit'::text NOT NULL,
    file text DEFAULT ''::text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    date_published date,
    author text DEFAULT ''::text NOT NULL,
    type text DEFAULT ''::text NOT NULL,
    platform text DEFAULT ''::text NOT NULL,
    port text DEFAULT ''::text NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    codes text DEFAULT ''::text NOT NULL,
    tags text DEFAULT ''::text NOT NULL,
    cve_ids text[] DEFAULT '{}'::text[] NOT NULL,
    source_url text DEFAULT ''::text NOT NULL,
    date_added date,
    date_updated date,
    synced_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.exploitdb_entries OWNER TO artex;

--
-- Name: exploitdb_sync; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.exploitdb_sync (
    id integer NOT NULL,
    source text DEFAULT 'https://gitlab.com/exploit-database/exploitdb'::text NOT NULL,
    exploits_sha text DEFAULT ''::text NOT NULL,
    shellcodes_sha text DEFAULT ''::text NOT NULL,
    exploits_count integer DEFAULT 0 NOT NULL,
    shellcodes_count integer DEFAULT 0 NOT NULL,
    last_attempt timestamp with time zone,
    last_success timestamp with time zone,
    last_error text DEFAULT ''::text NOT NULL,
    interval_seconds integer DEFAULT 18000 NOT NULL,
    CONSTRAINT exploitdb_sync_id_check CHECK ((id = 1))
);


ALTER TABLE public.exploitdb_sync OWNER TO artex;

--
-- Name: exploration_anchors; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.exploration_anchors (
    node_id bigint NOT NULL,
    asset_id bigint NOT NULL
);


ALTER TABLE public.exploration_anchors OWNER TO artex;

--
-- Name: exploration_edges; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.exploration_edges (
    exploration_id bigint NOT NULL,
    src_id bigint NOT NULL,
    dst_id bigint NOT NULL,
    rel text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_edge_noself CHECK ((src_id <> dst_id)),
    CONSTRAINT ck_edge_rel CHECK ((rel = ANY (ARRAY['spawns'::text, 'derived_from'::text, 'yields'::text, 'proves'::text, 'covers'::text])))
);


ALTER TABLE public.exploration_edges OWNER TO artex;

--
-- Name: exploration_nodes; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.exploration_nodes (
    id bigint NOT NULL,
    exploration_id bigint NOT NULL,
    kind text NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    state text DEFAULT 'open'::text NOT NULL,
    origin text,
    owner text,
    blocked_reason text,
    delete_reason text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    content_version integer DEFAULT 0 NOT NULL,
    cold_since_round bigint,
    last_heartbeat_at timestamp with time zone,
    unclaim_token text,
    CONSTRAINT ck_node_kind CHECK ((kind = ANY (ARRAY['begin'::text, 'goal'::text, 'intent'::text, 'fact'::text, 'finding'::text, 'hint'::text, 'digest'::text]))),
    CONSTRAINT ck_node_state CHECK ((((kind = 'begin'::text) AND (state = 'open'::text)) OR ((kind = 'intent'::text) AND (state = ANY (ARRAY['open'::text, 'running'::text, 'paused'::text, 'done'::text, 'blocked'::text, 'exhausted'::text, 'stopped'::text, 'deleted'::text]))) OR ((kind = 'goal'::text) AND (state = ANY (ARRAY['open'::text, 'met'::text, 'abandoned'::text]))) OR ((kind = 'fact'::text) AND (state = ANY (ARRAY['confirmed'::text, 'dismissed'::text, 'origin'::text]))) OR ((kind = 'finding'::text) AND (state = ANY (ARRAY['confirmed'::text, 'dismissed'::text]))) OR ((kind = 'hint'::text) AND (state = ANY (ARRAY['active'::text, 'consumed'::text]))) OR ((kind = 'digest'::text) AND (state = ANY (ARRAY['active'::text, 'superseded'::text])))))
);


ALTER TABLE public.exploration_nodes OWNER TO artex;

--
-- Name: exploration_nodes_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.exploration_nodes_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.exploration_nodes_id_seq OWNER TO artex;

--
-- Name: exploration_nodes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.exploration_nodes_id_seq OWNED BY public.exploration_nodes.id;


--
-- Name: explorations; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.explorations (
    id bigint NOT NULL,
    description text,
    goal text NOT NULL,
    status text DEFAULT 'open'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    round_no bigint DEFAULT 0 NOT NULL,
    CONSTRAINT explorations_status_check CHECK ((status = ANY (ARRAY['open'::text, 'achieved'::text, 'failed'::text])))
);


ALTER TABLE public.explorations OWNER TO artex;

--
-- Name: explorations_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.explorations_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.explorations_id_seq OWNER TO artex;

--
-- Name: explorations_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.explorations_id_seq OWNED BY public.explorations.id;


--
-- Name: finding_retests; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.finding_retests (
    id bigint NOT NULL,
    finding_id bigint NOT NULL,
    conversation_id bigint,
    status text DEFAULT 'pending'::text NOT NULL,
    verdict text DEFAULT ''::text NOT NULL,
    notes text DEFAULT ''::text NOT NULL,
    snapshot jsonb NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    evidence text DEFAULT ''::text NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    CONSTRAINT finding_retests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'running'::text, 'completed'::text, 'failed'::text, 'stopped'::text]))),
    CONSTRAINT finding_retests_verdict_check CHECK ((verdict = ANY (ARRAY[''::text, 'reproduced'::text, 'fixed'::text, 'inconclusive'::text])))
);


ALTER TABLE public.finding_retests OWNER TO artex;

--
-- Name: finding_retests_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.finding_retests_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.finding_retests_id_seq OWNER TO artex;

--
-- Name: finding_retests_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.finding_retests_id_seq OWNED BY public.finding_retests.id;


--
-- Name: finding_traffic_bindings; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.finding_traffic_bindings (
    id bigint NOT NULL,
    finding_id bigint NOT NULL,
    snapshot_id text NOT NULL,
    role text DEFAULT 'supporting'::text NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    "position" integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.finding_traffic_bindings OWNER TO artex;

--
-- Name: finding_traffic_bindings_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.finding_traffic_bindings_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.finding_traffic_bindings_id_seq OWNER TO artex;

--
-- Name: finding_traffic_bindings_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.finding_traffic_bindings_id_seq OWNED BY public.finding_traffic_bindings.id;


--
-- Name: finding_verifications; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.finding_verifications (
    id bigint NOT NULL,
    finding_id bigint NOT NULL,
    task_id bigint,
    state text NOT NULL,
    vuln_class text DEFAULT ''::text NOT NULL,
    probe text DEFAULT ''::text NOT NULL,
    poe integer DEFAULT 0 NOT NULL,
    comparison jsonb DEFAULT '{}'::jsonb NOT NULL,
    reasoning text DEFAULT ''::text NOT NULL,
    limitations jsonb DEFAULT '[]'::jsonb NOT NULL,
    evidence jsonb DEFAULT '[]'::jsonb NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    requests integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    adapter text DEFAULT ''::text NOT NULL,
    method text DEFAULT ''::text NOT NULL,
    outcome text DEFAULT ''::text NOT NULL,
    risk text DEFAULT ''::text NOT NULL,
    confidence double precision DEFAULT 0 NOT NULL
);


ALTER TABLE public.finding_verifications OWNER TO artex;

--
-- Name: finding_verifications_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.finding_verifications_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.finding_verifications_id_seq OWNER TO artex;

--
-- Name: finding_verifications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.finding_verifications_id_seq OWNED BY public.finding_verifications.id;


--
-- Name: findings; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.findings (
    id bigint NOT NULL,
    task_id bigint,
    node_id bigint,
    vulnclass text DEFAULT ''::text NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    severity text DEFAULT ''::text NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    evidence text DEFAULT ''::text NOT NULL,
    worker text DEFAULT ''::text NOT NULL,
    asset_ids jsonb DEFAULT '[]'::jsonb NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    report text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    evidence_version bigint DEFAULT 0 NOT NULL,
    report_evidence_version bigint DEFAULT 0 NOT NULL,
    poe_level smallint DEFAULT 0 NOT NULL,
    verification_status text DEFAULT 'unverified'::text NOT NULL,
    verification_note text DEFAULT ''::text NOT NULL,
    counterevidence text DEFAULT ''::text NOT NULL,
    confidence_rationale text DEFAULT ''::text NOT NULL,
    report_state text DEFAULT 'none'::text NOT NULL,
    dedup_key text
);


ALTER TABLE public.findings OWNER TO artex;

--
-- Name: findings_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.findings_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.findings_id_seq OWNER TO artex;

--
-- Name: findings_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.findings_id_seq OWNED BY public.findings.id;


--
-- Name: graph_entities; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.graph_entities (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    stable_id text NOT NULL,
    kind text NOT NULL,
    label text DEFAULT ''::text NOT NULL,
    asset_id bigint,
    finding_id bigint,
    attributes jsonb DEFAULT '{}'::jsonb NOT NULL,
    source text DEFAULT ''::text NOT NULL,
    confidence double precision DEFAULT 0 NOT NULL,
    state text DEFAULT 'unknown'::text NOT NULL,
    evidence jsonb DEFAULT '[]'::jsonb NOT NULL,
    explanation text DEFAULT ''::text NOT NULL,
    ingested boolean DEFAULT false NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT graph_entities_confidence_check CHECK (((confidence >= (0)::double precision) AND (confidence <= (1)::double precision))),
    CONSTRAINT graph_entities_kind_check CHECK ((kind = ANY (ARRAY['root_domain'::text, 'subdomain'::text, 'ip'::text, 'host'::text, 'service'::text, 'endpoint'::text, 'app'::text, 'credential'::text, 'finding'::text, 'identity'::text, 'iam_role'::text, 'permission'::text, 'group'::text, 'trust'::text, 'control'::text, 'boundary'::text, 'cloud_resource'::text]))),
    CONSTRAINT graph_entities_state_check CHECK ((state = ANY (ARRAY['hypothesized'::text, 'inferred'::text, 'partially_validated'::text, 'validated'::text, 'rejected'::text, 'blocked'::text, 'unknown'::text])))
);


ALTER TABLE public.graph_entities OWNER TO artex;

--
-- Name: graph_entities_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.graph_entities_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.graph_entities_id_seq OWNER TO artex;

--
-- Name: graph_entities_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.graph_entities_id_seq OWNED BY public.graph_entities.id;


--
-- Name: graph_events; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.graph_events (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    entity_id bigint,
    relationship_id bigint,
    stable_id text DEFAULT ''::text NOT NULL,
    kind text NOT NULL,
    previous_state text DEFAULT ''::text NOT NULL,
    state text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.graph_events OWNER TO artex;

--
-- Name: graph_events_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.graph_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.graph_events_id_seq OWNER TO artex;

--
-- Name: graph_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.graph_events_id_seq OWNED BY public.graph_events.id;


--
-- Name: graph_relationships; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.graph_relationships (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    stable_id text NOT NULL,
    src_entity_id bigint NOT NULL,
    dst_entity_id bigint NOT NULL,
    rel_type text NOT NULL,
    source text DEFAULT ''::text NOT NULL,
    confidence double precision DEFAULT 0 NOT NULL,
    state text DEFAULT 'unknown'::text NOT NULL,
    evidence jsonb DEFAULT '[]'::jsonb NOT NULL,
    explanation text DEFAULT ''::text NOT NULL,
    ingested boolean DEFAULT false NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT graph_relationships_confidence_check CHECK (((confidence >= (0)::double precision) AND (confidence <= (1)::double precision))),
    CONSTRAINT graph_relationships_rel_type_check CHECK ((rel_type = ANY (ARRAY['contains'::text, 'resolves_to'::text, 'exposes'::text, 'hosts'::text, 'has_finding'::text, 'stores_credential'::text, 'has_credential'::text, 'authenticates_to'::text, 'member_of'::text, 'grants'::text, 'can_assume'::text, 'trusts'::text, 'protects'::text, 'within_boundary'::text, 'reachable_via'::text, 'covers'::text, 'associated_with'::text]))),
    CONSTRAINT graph_relationships_state_check CHECK ((state = ANY (ARRAY['hypothesized'::text, 'inferred'::text, 'partially_validated'::text, 'validated'::text, 'rejected'::text, 'blocked'::text, 'unknown'::text])))
);


ALTER TABLE public.graph_relationships OWNER TO artex;

--
-- Name: graph_relationships_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.graph_relationships_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.graph_relationships_id_seq OWNER TO artex;

--
-- Name: graph_relationships_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.graph_relationships_id_seq OWNED BY public.graph_relationships.id;


--
-- Name: http_sequences; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.http_sequences (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    spec text NOT NULL,
    hosts jsonb DEFAULT '[]'::jsonb NOT NULL,
    step_count integer DEFAULT 0 NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.http_sequences OWNER TO artex;

--
-- Name: http_sequences_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.http_sequences_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.http_sequences_id_seq OWNER TO artex;

--
-- Name: http_sequences_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.http_sequences_id_seq OWNED BY public.http_sequences.id;


--
-- Name: intel_snapshots; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.intel_snapshots (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    digest text NOT NULL,
    understanding jsonb NOT NULL,
    counts jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.intel_snapshots OWNER TO artex;

--
-- Name: intel_snapshots_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.intel_snapshots_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.intel_snapshots_id_seq OWNER TO artex;

--
-- Name: intel_snapshots_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.intel_snapshots_id_seq OWNED BY public.intel_snapshots.id;


--
-- Name: intercept_pending; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.intercept_pending (
    id bigint NOT NULL,
    rule_id bigint,
    conversation_id bigint,
    task_id text,
    agent_name text DEFAULT ''::text NOT NULL,
    tool_name text NOT NULL,
    tool_input jsonb DEFAULT '{}'::jsonb NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    decided_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    audit jsonb,
    decision_source text DEFAULT ''::text NOT NULL,
    decided_by text DEFAULT ''::text NOT NULL,
    target_key text,
    CONSTRAINT intercept_pending_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'allowed'::text, 'denied'::text, 'timeout'::text])))
);


ALTER TABLE public.intercept_pending OWNER TO artex;

--
-- Name: intercept_pending_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.intercept_pending_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.intercept_pending_id_seq OWNER TO artex;

--
-- Name: intercept_pending_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.intercept_pending_id_seq OWNED BY public.intercept_pending.id;


--
-- Name: intercept_rules; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.intercept_rules (
    id bigint NOT NULL,
    name text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    match_target text NOT NULL,
    match_type text NOT NULL,
    pattern text NOT NULL,
    action text NOT NULL,
    message text DEFAULT ''::text NOT NULL,
    timeout_enabled boolean DEFAULT true NOT NULL,
    timeout_seconds integer DEFAULT 60 NOT NULL,
    timeout_action text DEFAULT 'deny'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT intercept_rules_action_check CHECK ((action = ANY (ARRAY['allow'::text, 'deny'::text, 'ask'::text]))),
    CONSTRAINT intercept_rules_match_target_check CHECK ((match_target = ANY (ARRAY['tool_name'::text, 'tool_input'::text]))),
    CONSTRAINT intercept_rules_match_type_check CHECK ((match_type = ANY (ARRAY['string'::text, 'regex'::text, 'argv'::text])))
);


ALTER TABLE public.intercept_rules OWNER TO artex;

--
-- Name: intercept_rules_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.intercept_rules_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.intercept_rules_id_seq OWNER TO artex;

--
-- Name: intercept_rules_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.intercept_rules_id_seq OWNED BY public.intercept_rules.id;


--
-- Name: kev_sync; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.kev_sync (
    id integer NOT NULL,
    catalog_version text DEFAULT ''::text NOT NULL,
    count integer DEFAULT 0 NOT NULL,
    last_attempt timestamp with time zone,
    last_success timestamp with time zone,
    last_error text DEFAULT ''::text NOT NULL,
    interval_seconds integer DEFAULT 18000 NOT NULL,
    CONSTRAINT kev_sync_id_check CHECK ((id = 1))
);


ALTER TABLE public.kev_sync OWNER TO artex;

--
-- Name: kev_vulnerabilities; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.kev_vulnerabilities (
    cve text NOT NULL,
    vendor_project text DEFAULT ''::text NOT NULL,
    product text DEFAULT ''::text NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    date_added date,
    due_date date,
    ransomware text DEFAULT ''::text NOT NULL,
    required_action text DEFAULT ''::text NOT NULL,
    notes text DEFAULT ''::text NOT NULL,
    short_description text DEFAULT ''::text NOT NULL,
    synced_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.kev_vulnerabilities OWNER TO artex;

--
-- Name: llm_profile_health; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.llm_profile_health (
    profile_id bigint NOT NULL,
    fails integer DEFAULT 0 NOT NULL,
    trips integer DEFAULT 0 NOT NULL,
    open_until timestamp with time zone,
    last_error text DEFAULT ''::text NOT NULL,
    last_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.llm_profile_health OWNER TO artex;

--
-- Name: llm_profiles; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.llm_profiles (
    id bigint NOT NULL,
    name text NOT NULL,
    format text NOT NULL,
    base_url text,
    proxy text,
    model text NOT NULL,
    api_key text,
    api_key_hint text,
    rate_per_second double precision DEFAULT 0 NOT NULL,
    rate_per_minute double precision DEFAULT 0 NOT NULL,
    context_window_k integer DEFAULT 0 NOT NULL,
    reasoning_effort text DEFAULT ''::text NOT NULL,
    thinking_type text DEFAULT ''::text NOT NULL,
    is_default boolean DEFAULT false NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    pool_exclude boolean DEFAULT false NOT NULL,
    streaming boolean DEFAULT true NOT NULL,
    max_tokens integer DEFAULT 0 NOT NULL,
    max_tokens_field text DEFAULT ''::text NOT NULL,
    session_header_key text DEFAULT ''::text NOT NULL,
    user_agent text DEFAULT ''::text NOT NULL,
    retry_connect_attempts integer DEFAULT 0 NOT NULL,
    retry_connect_interval_ms integer DEFAULT 0 NOT NULL,
    retry_empty_attempts integer DEFAULT 0 NOT NULL,
    retry_empty_interval_ms integer DEFAULT 0 NOT NULL,
    retry_stream_attempts integer DEFAULT 0 NOT NULL,
    retry_stream_interval_ms integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    price_input_per_m numeric(12,6),
    price_output_per_m numeric(12,6),
    price_cache_read_per_m numeric(12,6),
    price_cache_write_per_m numeric(12,6),
    user_id bigint,
    CONSTRAINT llm_profiles_format_check CHECK ((format = ANY (ARRAY['openai'::text, 'anthropic'::text, 'openai-responses'::text, 'ollama'::text]))),
    CONSTRAINT llm_profiles_max_tokens_check CHECK ((max_tokens >= 0)),
    CONSTRAINT llm_profiles_max_tokens_field_check CHECK ((max_tokens_field = ANY (ARRAY[''::text, 'max_completion_tokens'::text]))),
    CONSTRAINT llm_profiles_retry_check CHECK (((retry_connect_attempts >= '-1'::integer) AND (retry_empty_attempts >= '-1'::integer) AND (retry_stream_attempts >= '-1'::integer) AND (retry_connect_interval_ms >= 0) AND (retry_empty_interval_ms >= 0) AND (retry_stream_interval_ms >= 0)))
);


ALTER TABLE public.llm_profiles OWNER TO artex;

--
-- Name: llm_profiles_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.llm_profiles_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.llm_profiles_id_seq OWNER TO artex;

--
-- Name: llm_profiles_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.llm_profiles_id_seq OWNED BY public.llm_profiles.id;


--
-- Name: llm_records; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.llm_records (
    id bigint NOT NULL,
    ts timestamp with time zone DEFAULT now(),
    model text,
    profile_name text,
    session_id text,
    task_id text,
    worker text,
    latency_ms integer,
    input_tokens integer,
    output_tokens integer,
    cache_read integer,
    cache_write integer,
    status text,
    error text,
    request_body text,
    response_body text,
    raw_request text,
    raw_response text
);


ALTER TABLE public.llm_records OWNER TO artex;

--
-- Name: llm_records_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.llm_records_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.llm_records_id_seq OWNER TO artex;

--
-- Name: llm_records_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.llm_records_id_seq OWNED BY public.llm_records.id;


--
-- Name: llm_usage; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.llm_usage (
    id bigint NOT NULL,
    ts timestamp with time zone DEFAULT now() NOT NULL,
    task_id text,
    exploration_id bigint,
    worker text,
    model text,
    profile_name text,
    latency_ms integer,
    input_tokens integer DEFAULT 0 NOT NULL,
    output_tokens integer DEFAULT 0 NOT NULL,
    cache_read integer DEFAULT 0 NOT NULL,
    cache_write integer DEFAULT 0 NOT NULL,
    status text
);


ALTER TABLE public.llm_usage OWNER TO artex;

--
-- Name: llm_usage_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.llm_usage_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.llm_usage_id_seq OWNER TO artex;

--
-- Name: llm_usage_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.llm_usage_id_seq OWNED BY public.llm_usage.id;


--
-- Name: main_sessions; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.main_sessions (
    exploration_id bigint NOT NULL,
    seq integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.main_sessions OWNER TO artex;

--
-- Name: mcp_servers; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.mcp_servers (
    id bigint NOT NULL,
    name text NOT NULL,
    transport text NOT NULL,
    command text,
    args jsonb DEFAULT '[]'::jsonb NOT NULL,
    env jsonb DEFAULT '{}'::jsonb NOT NULL,
    url text,
    enabled boolean DEFAULT true NOT NULL,
    insecure boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    timeout_seconds integer DEFAULT 120 NOT NULL,
    last_connect_at timestamp with time zone,
    last_connect_ok boolean,
    last_connect_err text,
    CONSTRAINT mcp_servers_transport_check CHECK ((transport = ANY (ARRAY['stdio'::text, 'http'::text, 'sse'::text])))
);


ALTER TABLE public.mcp_servers OWNER TO artex;

--
-- Name: mcp_servers_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.mcp_servers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.mcp_servers_id_seq OWNER TO artex;

--
-- Name: mcp_servers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.mcp_servers_id_seq OWNED BY public.mcp_servers.id;


--
-- Name: mcp_tools_cache; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.mcp_tools_cache (
    id bigint NOT NULL,
    server_id bigint NOT NULL,
    tool_name text NOT NULL,
    description text,
    schema jsonb,
    discovered_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.mcp_tools_cache OWNER TO artex;

--
-- Name: mcp_tools_cache_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.mcp_tools_cache_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.mcp_tools_cache_id_seq OWNER TO artex;

--
-- Name: mcp_tools_cache_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.mcp_tools_cache_id_seq OWNED BY public.mcp_tools_cache.id;


--
-- Name: notification_channels; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.notification_channels (
    id bigint NOT NULL,
    name text NOT NULL,
    kind text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    mode text DEFAULT 'realtime'::text NOT NULL,
    filter jsonb DEFAULT '{}'::jsonb NOT NULL,
    rate_per_min integer DEFAULT 20 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.notification_channels OWNER TO artex;

--
-- Name: notification_channels_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.notification_channels_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.notification_channels_id_seq OWNER TO artex;

--
-- Name: notification_channels_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.notification_channels_id_seq OWNED BY public.notification_channels.id;


--
-- Name: notification_deliveries; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.notification_deliveries (
    id bigint NOT NULL,
    event_id bigint NOT NULL,
    channel_id bigint NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    last_error text DEFAULT ''::text NOT NULL,
    batch_id bigint,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone
);


ALTER TABLE public.notification_deliveries OWNER TO artex;

--
-- Name: notification_deliveries_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.notification_deliveries_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.notification_deliveries_id_seq OWNER TO artex;

--
-- Name: notification_deliveries_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.notification_deliveries_id_seq OWNED BY public.notification_deliveries.id;


--
-- Name: notification_events; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.notification_events (
    id bigint NOT NULL,
    kind text NOT NULL,
    finding_id bigint NOT NULL,
    snapshot jsonb NOT NULL,
    fanned_out boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.notification_events OWNER TO artex;

--
-- Name: notification_events_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.notification_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.notification_events_id_seq OWNER TO artex;

--
-- Name: notification_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.notification_events_id_seq OWNED BY public.notification_events.id;


--
-- Name: nvd_cve_cpes; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.nvd_cve_cpes (
    cve text NOT NULL,
    part text DEFAULT ''::text NOT NULL,
    vendor text DEFAULT ''::text NOT NULL,
    product text DEFAULT ''::text NOT NULL,
    version text DEFAULT ''::text NOT NULL,
    version_start_incl text DEFAULT ''::text NOT NULL,
    version_start_excl text DEFAULT ''::text NOT NULL,
    version_end_incl text DEFAULT ''::text NOT NULL,
    version_end_excl text DEFAULT ''::text NOT NULL,
    vulnerable boolean DEFAULT true NOT NULL
);


ALTER TABLE public.nvd_cve_cpes OWNER TO artex;

--
-- Name: nvd_cves; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.nvd_cves (
    cve text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    cvss_score double precision,
    cvss_severity text DEFAULT ''::text NOT NULL,
    cvss_vector text DEFAULT ''::text NOT NULL,
    cvss_version text DEFAULT ''::text NOT NULL,
    cvss_v4_score double precision,
    cvss_v4_severity text DEFAULT ''::text NOT NULL,
    cwe text[] DEFAULT '{}'::text[] NOT NULL,
    published timestamp with time zone,
    last_modified timestamp with time zone,
    vuln_status text DEFAULT ''::text NOT NULL,
    references_count integer DEFAULT 0 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.nvd_cves OWNER TO artex;

--
-- Name: nvd_sync; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.nvd_sync (
    id integer NOT NULL,
    cursor integer DEFAULT 0 NOT NULL,
    total integer DEFAULT 0 NOT NULL,
    backfill_done boolean DEFAULT false NOT NULL,
    watermark timestamp with time zone,
    last_attempt timestamp with time zone,
    last_success timestamp with time zone,
    last_error text DEFAULT ''::text NOT NULL,
    interval_seconds integer DEFAULT 18000 NOT NULL,
    cves_count integer DEFAULT 0 NOT NULL,
    CONSTRAINT nvd_sync_id_check CHECK ((id = 1))
);


ALTER TABLE public.nvd_sync OWNER TO artex;

--
-- Name: oob_interactions; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.oob_interactions (
    id bigint NOT NULL,
    token text NOT NULL,
    kind text DEFAULT 'http'::text NOT NULL,
    source text DEFAULT ''::text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    task_id bigint,
    received_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.oob_interactions OWNER TO artex;

--
-- Name: oob_interactions_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.oob_interactions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.oob_interactions_id_seq OWNER TO artex;

--
-- Name: oob_interactions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.oob_interactions_id_seq OWNED BY public.oob_interactions.id;


--
-- Name: operation_jobs; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.operation_jobs (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    kind text NOT NULL,
    target text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    dedup_key text DEFAULT ''::text NOT NULL,
    progress text DEFAULT ''::text NOT NULL,
    result_ref text DEFAULT ''::text NOT NULL,
    result jsonb,
    error text DEFAULT ''::text NOT NULL,
    requested_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    CONSTRAINT operation_jobs_kind_check CHECK ((kind = ANY (ARRAY['verify_finding'::text, 'secret_scan'::text, 'dependency_scan'::text, 'http_sequence'::text, 'identity_diff'::text, 'vuln_probe'::text]))),
    CONSTRAINT operation_jobs_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'running'::text, 'completed'::text, 'failed'::text, 'cancelled'::text, 'rejected'::text])))
);


ALTER TABLE public.operation_jobs OWNER TO artex;

--
-- Name: operation_jobs_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.operation_jobs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.operation_jobs_id_seq OWNER TO artex;

--
-- Name: operation_jobs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.operation_jobs_id_seq OWNED BY public.operation_jobs.id;


--
-- Name: password_resets; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.password_resets (
    id bigint NOT NULL,
    user_id bigint NOT NULL,
    token_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    requested_ip text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.password_resets OWNER TO artex;

--
-- Name: password_resets_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.password_resets_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.password_resets_id_seq OWNER TO artex;

--
-- Name: password_resets_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.password_resets_id_seq OWNED BY public.password_resets.id;


--
-- Name: payload_library; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.payload_library (
    id bigint NOT NULL,
    class text NOT NULL,
    tech text[] DEFAULT '{}'::text[] NOT NULL,
    param_type text[] DEFAULT '{}'::text[] NOT NULL,
    payload text NOT NULL,
    encoding text DEFAULT 'raw'::text NOT NULL,
    requires text[] DEFAULT '{}'::text[] NOT NULL,
    mutates boolean DEFAULT false NOT NULL,
    oob boolean DEFAULT false NOT NULL,
    verify_hint text DEFAULT ''::text NOT NULL,
    expected_signal text DEFAULT ''::text NOT NULL,
    confidence double precision DEFAULT 0.3 NOT NULL,
    author text DEFAULT ''::text NOT NULL,
    source text DEFAULT 'seed'::text NOT NULL,
    hit_count integer DEFAULT 0 NOT NULL,
    miss_count integer DEFAULT 0 NOT NULL,
    task_id bigint,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT payload_library_source_check CHECK ((source = ANY (ARRAY['seed'::text, 'authored'::text])))
);


ALTER TABLE public.payload_library OWNER TO artex;

--
-- Name: payload_library_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.payload_library_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.payload_library_id_seq OWNER TO artex;

--
-- Name: payload_library_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.payload_library_id_seq OWNED BY public.payload_library.id;


--
-- Name: remediation_events; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.remediation_events (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    record_id bigint NOT NULL,
    finding_id bigint NOT NULL,
    action text NOT NULL,
    from_state text DEFAULT ''::text NOT NULL,
    to_state text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.remediation_events OWNER TO artex;

--
-- Name: remediation_events_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.remediation_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.remediation_events_id_seq OWNER TO artex;

--
-- Name: remediation_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.remediation_events_id_seq OWNED BY public.remediation_events.id;


--
-- Name: remediation_records; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.remediation_records (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    finding_id bigint NOT NULL,
    state text NOT NULL,
    owner text DEFAULT ''::text NOT NULL,
    recommendation jsonb DEFAULT '{}'::jsonb NOT NULL,
    applied_at timestamp with time zone,
    resolved_at timestamp with time zone,
    risk_accepted_reason text DEFAULT ''::text NOT NULL,
    updated_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT remediation_records_state_check CHECK ((state = ANY (ARRAY['open'::text, 'recommended'::text, 'approved'::text, 'in_progress'::text, 'applied'::text, 'verification_pending'::text, 'resolved'::text, 'partially_resolved'::text, 'reopened'::text, 'risk_accepted'::text, 'unable_to_verify'::text])))
);


ALTER TABLE public.remediation_records OWNER TO artex;

--
-- Name: remediation_records_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.remediation_records_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.remediation_records_id_seq OWNER TO artex;

--
-- Name: remediation_records_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.remediation_records_id_seq OWNED BY public.remediation_records.id;


--
-- Name: remediation_retests; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.remediation_retests (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    finding_id bigint NOT NULL,
    record_id bigint,
    dedupe_key text DEFAULT ''::text NOT NULL,
    schedule_kind text NOT NULL,
    state text NOT NULL,
    plan jsonb DEFAULT '{}'::jsonb NOT NULL,
    attempt integer DEFAULT 0 NOT NULL,
    max_attempts integer DEFAULT 3 NOT NULL,
    interval_seconds integer DEFAULT 0 NOT NULL,
    next_run_at timestamp with time zone DEFAULT now() NOT NULL,
    last_attempt_at timestamp with time zone,
    expires_at timestamp with time zone,
    lease_until timestamp with time zone,
    lease_owner text DEFAULT ''::text NOT NULL,
    last_outcome text DEFAULT ''::text NOT NULL,
    last_reason text DEFAULT ''::text NOT NULL,
    last_verification_id bigint,
    last_error text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT remediation_retests_schedule_kind_check CHECK ((schedule_kind = ANY (ARRAY['immediate'::text, 'delayed'::text, 'scheduled'::text, 'recurring'::text, 'manual'::text]))),
    CONSTRAINT remediation_retests_state_check CHECK ((state = ANY (ARRAY['scheduled'::text, 'ready'::text, 'running'::text, 'awaiting_approval'::text, 'completed'::text, 'cancelled'::text, 'expired'::text, 'failed'::text, 'blocked'::text])))
);


ALTER TABLE public.remediation_retests OWNER TO artex;

--
-- Name: remediation_retests_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.remediation_retests_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.remediation_retests_id_seq OWNER TO artex;

--
-- Name: remediation_retests_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.remediation_retests_id_seq OWNED BY public.remediation_retests.id;


--
-- Name: remediation_verifications; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.remediation_verifications (
    id bigint NOT NULL,
    record_id bigint NOT NULL,
    task_id bigint NOT NULL,
    finding_id bigint NOT NULL,
    before_verification_id bigint,
    after_verification_id bigint,
    outcome text NOT NULL,
    comparison jsonb DEFAULT '{}'::jsonb NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT remediation_verifications_outcome_check CHECK ((outcome = ANY (ARRAY['fully_fixed'::text, 'partially_reduced'::text, 'not_fixed'::text, 'regression'::text, 'unverifiable'::text])))
);


ALTER TABLE public.remediation_verifications OWNER TO artex;

--
-- Name: remediation_verifications_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.remediation_verifications_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.remediation_verifications_id_seq OWNER TO artex;

--
-- Name: remediation_verifications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.remediation_verifications_id_seq OWNED BY public.remediation_verifications.id;


--
-- Name: rsi_lesson_evidence; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.rsi_lesson_evidence (
    lesson_id bigint NOT NULL,
    source_kind text NOT NULL,
    source_id bigint NOT NULL,
    detail text DEFAULT ''::text NOT NULL
);


ALTER TABLE public.rsi_lesson_evidence OWNER TO artex;

--
-- Name: rsi_lesson_usage; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.rsi_lesson_usage (
    lesson_id bigint NOT NULL,
    task_id bigint NOT NULL,
    mode text NOT NULL,
    shown_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT rsi_lesson_usage_mode_check CHECK ((mode = ANY (ARRAY['shadow'::text, 'inject'::text])))
);


ALTER TABLE public.rsi_lesson_usage OWNER TO artex;

--
-- Name: rsi_lessons; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.rsi_lessons (
    id bigint NOT NULL,
    dedupe_key text NOT NULL,
    kind text NOT NULL,
    cue text NOT NULL,
    action text NOT NULL,
    category_id bigint,
    company_id bigint,
    status text DEFAULT 'candidate'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT rsi_lessons_kind_check CHECK ((kind = ANY (ARRAY['positive'::text, 'negative'::text, 'caution'::text]))),
    CONSTRAINT rsi_lessons_status_check CHECK ((status = ANY (ARRAY['candidate'::text, 'adopted'::text, 'retired'::text])))
);


ALTER TABLE public.rsi_lessons OWNER TO artex;

--
-- Name: rsi_lessons_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.rsi_lessons_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.rsi_lessons_id_seq OWNER TO artex;

--
-- Name: rsi_lessons_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.rsi_lessons_id_seq OWNED BY public.rsi_lessons.id;


--
-- Name: scheduler_state; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.scheduler_state (
    key text NOT NULL,
    value text DEFAULT ''::text NOT NULL
);


ALTER TABLE public.scheduler_state OWNER TO artex;

--
-- Name: schema_migrations; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.schema_migrations (
    version integer NOT NULL,
    name text,
    checksum text,
    applied_at timestamp with time zone DEFAULT now()
);


ALTER TABLE public.schema_migrations OWNER TO artex;

--
-- Name: server_logs; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.server_logs (
    id bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    level text DEFAULT 'info'::text NOT NULL,
    tag text DEFAULT ''::text NOT NULL,
    text text DEFAULT ''::text NOT NULL
);


ALTER TABLE public.server_logs OWNER TO artex;

--
-- Name: server_logs_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.server_logs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.server_logs_id_seq OWNER TO artex;

--
-- Name: server_logs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.server_logs_id_seq OWNED BY public.server_logs.id;


--
-- Name: settings; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.settings (
    key text NOT NULL,
    value text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.settings OWNER TO artex;

--
-- Name: side_question_requests; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.side_question_requests (
    id text NOT NULL,
    ordinal bigint NOT NULL,
    session_key text NOT NULL,
    generation bigint NOT NULL,
    client_id text NOT NULL,
    question text NOT NULL,
    answer text DEFAULT ''::text NOT NULL,
    status text NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    model jsonb NOT NULL,
    snapshot_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    sequence bigint DEFAULT 0 NOT NULL,
    usage jsonb DEFAULT '{}'::jsonb NOT NULL,
    context_info jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT side_question_requests_status_check CHECK ((status = ANY (ARRAY['running'::text, 'completed'::text, 'failed'::text, 'cancelled'::text, 'interrupted'::text])))
);


ALTER TABLE public.side_question_requests OWNER TO artex;

--
-- Name: side_question_requests_ordinal_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.side_question_requests_ordinal_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.side_question_requests_ordinal_seq OWNER TO artex;

--
-- Name: side_question_requests_ordinal_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.side_question_requests_ordinal_seq OWNED BY public.side_question_requests.ordinal;


--
-- Name: side_question_sessions; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.side_question_sessions (
    session_key text NOT NULL,
    conversation_id bigint,
    task_id bigint,
    exploration_id bigint,
    intent_id bigint,
    run_id bigint NOT NULL,
    version bigint NOT NULL,
    snapshot jsonb NOT NULL,
    generation bigint DEFAULT 0 NOT NULL,
    memory jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT side_question_sessions_check CHECK ((((conversation_id IS NOT NULL) AND (task_id IS NULL) AND (exploration_id IS NULL) AND (intent_id IS NULL)) OR ((conversation_id IS NULL) AND (task_id IS NOT NULL) AND (exploration_id IS NOT NULL))))
);


ALTER TABLE public.side_question_sessions OWNER TO artex;

--
-- Name: skill_usage; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.skill_usage (
    id bigint NOT NULL,
    ts timestamp with time zone DEFAULT now() NOT NULL,
    skill text NOT NULL,
    agent_key text,
    task_id bigint,
    exploration_id bigint,
    intent_id bigint,
    session_id text,
    args_len integer DEFAULT 0 NOT NULL,
    found boolean DEFAULT true NOT NULL
);


ALTER TABLE public.skill_usage OWNER TO artex;

--
-- Name: skill_usage_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.skill_usage_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.skill_usage_id_seq OWNER TO artex;

--
-- Name: skill_usage_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.skill_usage_id_seq OWNED BY public.skill_usage.id;


--
-- Name: strategy_decisions; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.strategy_decisions (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    version integer DEFAULT 0 NOT NULL,
    kind text NOT NULL,
    detail jsonb,
    reason text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.strategy_decisions OWNER TO artex;

--
-- Name: strategy_decisions_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.strategy_decisions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.strategy_decisions_id_seq OWNER TO artex;

--
-- Name: strategy_decisions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.strategy_decisions_id_seq OWNED BY public.strategy_decisions.id;


--
-- Name: strategy_versions; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.strategy_versions (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    version integer NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    strategy jsonb NOT NULL,
    intel_digest text DEFAULT ''::text NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT strategy_versions_status_check CHECK ((status = ANY (ARRAY['active'::text, 'paused'::text, 'cancelled'::text, 'completed'::text])))
);


ALTER TABLE public.strategy_versions OWNER TO artex;

--
-- Name: strategy_versions_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.strategy_versions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.strategy_versions_id_seq OWNER TO artex;

--
-- Name: strategy_versions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.strategy_versions_id_seq OWNED BY public.strategy_versions.id;


--
-- Name: target_gate_exemption_log; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.target_gate_exemption_log (
    id bigint NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    changed_by text DEFAULT ''::text NOT NULL,
    before jsonb,
    after jsonb,
    digest text DEFAULT ''::text NOT NULL
);


ALTER TABLE public.target_gate_exemption_log OWNER TO artex;

--
-- Name: target_gate_exemption_log_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.target_gate_exemption_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.target_gate_exemption_log_id_seq OWNER TO artex;

--
-- Name: target_gate_exemption_log_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.target_gate_exemption_log_id_seq OWNED BY public.target_gate_exemption_log.id;


--
-- Name: target_pins; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.target_pins (
    id bigint NOT NULL,
    task_id bigint,
    conversation_id bigint,
    host text NOT NULL,
    port integer DEFAULT 0 NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    pinned_ips text[] DEFAULT '{}'::text[] NOT NULL,
    resolver text DEFAULT ''::text NOT NULL,
    resolved_at timestamp with time zone DEFAULT now() NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    intercept_id bigint,
    decided_by text DEFAULT ''::text NOT NULL,
    decided_from text DEFAULT ''::text NOT NULL,
    name_only_effective boolean DEFAULT false NOT NULL,
    revoked_at timestamp with time zone,
    revoked_reason text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.target_pins OWNER TO artex;

--
-- Name: target_pins_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.target_pins_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.target_pins_id_seq OWNER TO artex;

--
-- Name: target_pins_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.target_pins_id_seq OWNED BY public.target_pins.id;


--
-- Name: task_archives; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_archives (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    state text DEFAULT 'archive_queued'::text NOT NULL,
    phase text DEFAULT 'queued'::text NOT NULL,
    progress integer DEFAULT 0 NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    warnings jsonb DEFAULT '[]'::jsonb NOT NULL,
    format_version integer DEFAULT 2 NOT NULL,
    archive_path text DEFAULT ''::text NOT NULL,
    sha256 text DEFAULT ''::text NOT NULL,
    original_size bigint DEFAULT 0 NOT NULL,
    compressed_size bigint DEFAULT 0 NOT NULL,
    task_name text DEFAULT ''::text NOT NULL,
    task_description text DEFAULT ''::text NOT NULL,
    task_goal text DEFAULT ''::text NOT NULL,
    original_status text DEFAULT ''::text NOT NULL,
    category_id_snapshot bigint,
    category_name_snapshot text DEFAULT ''::text NOT NULL,
    source_task_ids bigint[] DEFAULT '{}'::bigint[] NOT NULL,
    remaining_timeout_seconds bigint DEFAULT 0 NOT NULL,
    data_counts jsonb DEFAULT '{}'::jsonb NOT NULL,
    aggregate_stats jsonb DEFAULT '{}'::jsonb NOT NULL,
    archived_at timestamp with time zone,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    owner_user_id bigint,
    CONSTRAINT task_archives_progress_check CHECK (((progress >= 0) AND (progress <= 100))),
    CONSTRAINT task_archives_state_check CHECK ((state = ANY (ARRAY['archive_queued'::text, 'archiving'::text, 'archive_failed'::text, 'ready'::text, 'restore_queued'::text, 'restoring'::text, 'restore_failed'::text, 'delete_queued'::text, 'deleting'::text, 'delete_failed'::text])))
);


ALTER TABLE public.task_archives OWNER TO artex;

--
-- Name: task_archives_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.task_archives_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.task_archives_id_seq OWNER TO artex;

--
-- Name: task_archives_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.task_archives_id_seq OWNED BY public.task_archives.id;


--
-- Name: task_asset_links; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_asset_links (
    task_id bigint NOT NULL,
    asset_id bigint NOT NULL,
    source text DEFAULT 'system'::text NOT NULL,
    source_summary text DEFAULT ''::text NOT NULL,
    source_node_id bigint,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.task_asset_links OWNER TO artex;

--
-- Name: task_categories; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_categories (
    id bigint NOT NULL,
    name text NOT NULL,
    nkey text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.task_categories OWNER TO artex;

--
-- Name: task_categories_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.task_categories_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.task_categories_id_seq OWNER TO artex;

--
-- Name: task_categories_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.task_categories_id_seq OWNED BY public.task_categories.id;


--
-- Name: task_constraints; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_constraints (
    id bigint NOT NULL,
    exploration_id bigint NOT NULL,
    kind text NOT NULL,
    text text NOT NULL,
    origin text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_constraints_kind_check CHECK ((kind = ANY (ARRAY['allow'::text, 'deny'::text])))
);


ALTER TABLE public.task_constraints OWNER TO artex;

--
-- Name: task_constraints_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.task_constraints_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.task_constraints_id_seq OWNER TO artex;

--
-- Name: task_constraints_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.task_constraints_id_seq OWNED BY public.task_constraints.id;


--
-- Name: task_credentials; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_credentials (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    domain text NOT NULL,
    username text NOT NULL,
    password text DEFAULT ''::text NOT NULL,
    source text DEFAULT 'user'::text NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_credentials_source_check CHECK ((source = ANY (ARRAY['user'::text, 'agent'::text])))
);


ALTER TABLE public.task_credentials OWNER TO artex;

--
-- Name: task_credentials_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.task_credentials_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.task_credentials_id_seq OWNER TO artex;

--
-- Name: task_credentials_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.task_credentials_id_seq OWNED BY public.task_credentials.id;


--
-- Name: task_cve_intel_snapshots; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_cve_intel_snapshots (
    task_id bigint NOT NULL,
    generated_at timestamp with time zone DEFAULT now() NOT NULL,
    count integer DEFAULT 0 NOT NULL,
    affected integer DEFAULT 0 NOT NULL,
    payload jsonb NOT NULL
);


ALTER TABLE public.task_cve_intel_snapshots OWNER TO artex;

--
-- Name: task_intercept_rules; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_intercept_rules (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    action text DEFAULT 'block'::text NOT NULL,
    kind text NOT NULL,
    pattern text NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_intercept_rules_action_check CHECK ((action = ANY (ARRAY['block'::text, 'allow'::text]))),
    CONSTRAINT task_intercept_rules_kind_check CHECK ((kind = ANY (ARRAY['exact_domain'::text, 'exact_ip'::text, 'exact_url'::text, 'fuzzy_domain'::text, 'fuzzy_ip'::text, 'fuzzy_url'::text, 'cidr'::text])))
);


ALTER TABLE public.task_intercept_rules OWNER TO artex;

--
-- Name: task_intercept_rules_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.task_intercept_rules_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.task_intercept_rules_id_seq OWNER TO artex;

--
-- Name: task_intercept_rules_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.task_intercept_rules_id_seq OWNED BY public.task_intercept_rules.id;


--
-- Name: task_llm_profiles; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_llm_profiles (
    task_id bigint NOT NULL,
    profile_id bigint NOT NULL,
    "position" integer NOT NULL,
    status text DEFAULT 'ready'::text NOT NULL,
    last_error text,
    exhausted_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_llm_profiles_position_check CHECK (("position" >= 0)),
    CONSTRAINT task_llm_profiles_status_check CHECK ((status = ANY (ARRAY['ready'::text, 'quota_exhausted'::text])))
);


ALTER TABLE public.task_llm_profiles OWNER TO artex;

--
-- Name: task_relations; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_relations (
    task_id bigint NOT NULL,
    source_task_id bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_task_relation_not_self CHECK ((task_id <> source_task_id))
);


ALTER TABLE public.task_relations OWNER TO artex;

--
-- Name: task_scope; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_scope (
    id bigint NOT NULL,
    task_id bigint NOT NULL,
    kind text NOT NULL,
    company_id bigint,
    domain text,
    net cidr,
    value text,
    source text DEFAULT 'auto'::text NOT NULL,
    reason text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT task_scope_kind_check CHECK ((kind = ANY (ARRAY['company'::text, 'root_domain'::text, 'subdomain'::text, 'ip'::text, 'cidr'::text, 'icp'::text, 'keyword'::text]))),
    CONSTRAINT task_scope_source_check CHECK ((source = ANY (ARRAY['auto'::text, 'agent'::text, 'manual'::text])))
);


ALTER TABLE public.task_scope OWNER TO artex;

--
-- Name: task_scope_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.task_scope_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.task_scope_id_seq OWNER TO artex;

--
-- Name: task_scope_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.task_scope_id_seq OWNED BY public.task_scope.id;


--
-- Name: task_templates; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.task_templates (
    id bigint NOT NULL,
    name text NOT NULL,
    nkey text NOT NULL,
    description text NOT NULL,
    goal text NOT NULL,
    category_id bigint,
    intercept_rules jsonb DEFAULT '[]'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.task_templates OWNER TO artex;

--
-- Name: task_templates_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.task_templates_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.task_templates_id_seq OWNER TO artex;

--
-- Name: task_templates_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.task_templates_id_seq OWNED BY public.task_templates.id;


--
-- Name: tasks; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.tasks (
    id bigint NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    category_id bigint,
    description text NOT NULL,
    goal text NOT NULL,
    exploration_id bigint NOT NULL,
    status text DEFAULT 'created'::text NOT NULL,
    paused boolean DEFAULT false NOT NULL,
    queued boolean DEFAULT false NOT NULL,
    queued_at timestamp with time zone,
    queue_mode text DEFAULT ''::text NOT NULL,
    llm_profile_id bigint,
    active_llm_profile_id bigint,
    llm_chain_revision bigint DEFAULT 0 NOT NULL,
    llm_rotate boolean DEFAULT false NOT NULL,
    company_id bigint,
    parent_ref text,
    timeout_seconds integer DEFAULT 0 NOT NULL,
    plan_heartbeat_seconds integer DEFAULT 300 NOT NULL,
    plan_quiet_mode boolean DEFAULT true NOT NULL,
    coverage_enabled boolean DEFAULT true NOT NULL,
    pinned_at timestamp with time zone,
    first_run_at timestamp with time zone,
    deadline_at timestamp with time zone,
    archived_at timestamp with time zone,
    deleted_at timestamp with time zone,
    completed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    target_gate boolean DEFAULT false NOT NULL,
    paused_at timestamp with time zone,
    end_reason text DEFAULT ''::text NOT NULL,
    owner_user_id bigint,
    CONSTRAINT tasks_status_check CHECK ((status = ANY (ARRAY['created'::text, 'running'::text, 'paused'::text, 'done'::text, 'failed'::text, 'timeout'::text])))
);


ALTER TABLE public.tasks OWNER TO artex;

--
-- Name: tasks_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.tasks_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.tasks_id_seq OWNER TO artex;

--
-- Name: tasks_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.tasks_id_seq OWNED BY public.tasks.id;


--
-- Name: tool_modules; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.tool_modules (
    tool_id text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    updated_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.tool_modules OWNER TO artex;

--
-- Name: tool_runs; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.tool_runs (
    id bigint NOT NULL,
    tool_id text NOT NULL,
    operation text NOT NULL,
    task_id bigint,
    source text DEFAULT 'dashboard'::text NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    target text DEFAULT ''::text NOT NULL,
    parser text DEFAULT ''::text NOT NULL,
    command jsonb,
    dedup_key text DEFAULT ''::text NOT NULL,
    summary jsonb,
    observations jsonb,
    stdout text DEFAULT ''::text NOT NULL,
    stderr text DEFAULT ''::text NOT NULL,
    exit_code integer,
    duration_ms bigint DEFAULT 0 NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    error text DEFAULT ''::text NOT NULL,
    requested_by text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    CONSTRAINT tool_runs_source_check CHECK ((source = ANY (ARRAY['dashboard'::text, 'agent'::text, 'system'::text, 'campaign'::text]))),
    CONSTRAINT tool_runs_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'running'::text, 'completed'::text, 'failed'::text, 'cancelled'::text, 'rejected'::text])))
);


ALTER TABLE public.tool_runs OWNER TO artex;

--
-- Name: tool_runs_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.tool_runs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.tool_runs_id_seq OWNER TO artex;

--
-- Name: tool_runs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.tool_runs_id_seq OWNED BY public.tool_runs.id;


--
-- Name: tool_usage; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.tool_usage (
    id bigint NOT NULL,
    ts timestamp with time zone DEFAULT now() NOT NULL,
    tool_key text NOT NULL,
    agent_key text,
    task_id bigint,
    exploration_id bigint,
    intent_id bigint,
    session_id text
);


ALTER TABLE public.tool_usage OWNER TO artex;

--
-- Name: tool_usage_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.tool_usage_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.tool_usage_id_seq OWNER TO artex;

--
-- Name: tool_usage_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.tool_usage_id_seq OWNED BY public.tool_usage.id;


--
-- Name: tools; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.tools (
    key text NOT NULL,
    system boolean DEFAULT true NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    schema jsonb DEFAULT '{}'::jsonb NOT NULL,
    agents jsonb DEFAULT '[]'::jsonb NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    kind text DEFAULT 'builtin'::text NOT NULL,
    exec jsonb DEFAULT '{}'::jsonb NOT NULL,
    deferred boolean DEFAULT false NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


ALTER TABLE public.tools OWNER TO artex;

--
-- Name: traffic_evidence_snapshots; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.traffic_evidence_snapshots (
    id text NOT NULL,
    source_traffic_id text NOT NULL,
    captured_at bigint NOT NULL,
    url text NOT NULL,
    method text NOT NULL,
    status integer NOT NULL,
    content_type text DEFAULT ''::text NOT NULL,
    req_head text NOT NULL,
    resp_head text NOT NULL,
    req_hash text NOT NULL,
    resp_hash text NOT NULL,
    req_len bigint NOT NULL,
    resp_len bigint NOT NULL,
    unreferenced_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    rewritten boolean DEFAULT false NOT NULL,
    rewrite_rule_ids bigint[] DEFAULT '{}'::bigint[] NOT NULL
);


ALTER TABLE public.traffic_evidence_snapshots OWNER TO artex;

--
-- Name: traffic_rewrite_rules; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.traffic_rewrite_rules (
    id bigint NOT NULL,
    name text NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    phase text NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    matchers jsonb NOT NULL,
    actions jsonb NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT traffic_rewrite_rules_phase_check CHECK ((phase = ANY (ARRAY['request'::text, 'response'::text])))
);


ALTER TABLE public.traffic_rewrite_rules OWNER TO artex;

--
-- Name: traffic_rewrite_rules_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.traffic_rewrite_rules_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.traffic_rewrite_rules_id_seq OWNER TO artex;

--
-- Name: traffic_rewrite_rules_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.traffic_rewrite_rules_id_seq OWNED BY public.traffic_rewrite_rules.id;


--
-- Name: users; Type: TABLE; Schema: public; Owner: artex
--

CREATE TABLE public.users (
    id bigint NOT NULL,
    username text NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    password_hash text DEFAULT ''::text NOT NULL,
    role text DEFAULT 'member'::text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    token_version bigint DEFAULT 1 NOT NULL,
    active_llm_profile_id bigint,
    note text DEFAULT ''::text NOT NULL,
    approved_at timestamp with time zone,
    approved_by text DEFAULT ''::text NOT NULL,
    last_login_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    CONSTRAINT users_role_check CHECK ((role = ANY (ARRAY['admin'::text, 'member'::text]))),
    CONSTRAINT users_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'active'::text, 'disabled'::text])))
);


ALTER TABLE public.users OWNER TO artex;

--
-- Name: users_id_seq; Type: SEQUENCE; Schema: public; Owner: artex
--

CREATE SEQUENCE public.users_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE public.users_id_seq OWNER TO artex;

--
-- Name: users_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: artex
--

ALTER SEQUENCE public.users_id_seq OWNED BY public.users.id;


--
-- Name: activity id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.activity ALTER COLUMN id SET DEFAULT nextval('public.activity_id_seq'::regclass);


--
-- Name: activity_outbox id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.activity_outbox ALTER COLUMN id SET DEFAULT nextval('public.activity_outbox_id_seq'::regclass);


--
-- Name: agent_prompt_vars id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompt_vars ALTER COLUMN id SET DEFAULT nextval('public.agent_prompt_vars_id_seq'::regclass);


--
-- Name: agent_prompts id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompts ALTER COLUMN id SET DEFAULT nextval('public.agent_prompts_id_seq'::regclass);


--
-- Name: agent_triggers id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_triggers ALTER COLUMN id SET DEFAULT nextval('public.agent_triggers_id_seq'::regclass);


--
-- Name: agents id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agents ALTER COLUMN id SET DEFAULT nextval('public.agents_id_seq'::regclass);


--
-- Name: asset_intercept_rules id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.asset_intercept_rules ALTER COLUMN id SET DEFAULT nextval('public.asset_intercept_rules_id_seq'::regclass);


--
-- Name: assets id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.assets ALTER COLUMN id SET DEFAULT nextval('public.assets_id_seq'::regclass);


--
-- Name: attack_path_events id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_path_events ALTER COLUMN id SET DEFAULT nextval('public.attack_path_events_id_seq'::regclass);


--
-- Name: attack_paths id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_paths ALTER COLUMN id SET DEFAULT nextval('public.attack_paths_id_seq'::regclass);


--
-- Name: browser_events id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.browser_events ALTER COLUMN id SET DEFAULT nextval('public.browser_events_id_seq'::regclass);


--
-- Name: companies id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.companies ALTER COLUMN id SET DEFAULT nextval('public.companies_id_seq'::regclass);


--
-- Name: company_scope id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.company_scope ALTER COLUMN id SET DEFAULT nextval('public.company_scope_id_seq'::regclass);


--
-- Name: conversation_activities id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.conversation_activities ALTER COLUMN id SET DEFAULT nextval('public.conversation_activities_id_seq'::regclass);


--
-- Name: conversations id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.conversations ALTER COLUMN id SET DEFAULT nextval('public.conversations_id_seq'::regclass);


--
-- Name: coverage_ledger id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.coverage_ledger ALTER COLUMN id SET DEFAULT nextval('public.coverage_ledger_id_seq'::regclass);


--
-- Name: coverage_ledger_history id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.coverage_ledger_history ALTER COLUMN id SET DEFAULT nextval('public.coverage_ledger_history_id_seq'::regclass);


--
-- Name: detection_connectors id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_connectors ALTER COLUMN id SET DEFAULT nextval('public.detection_connectors_id_seq'::regclass);


--
-- Name: detection_queries id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_queries ALTER COLUMN id SET DEFAULT nextval('public.detection_queries_id_seq'::regclass);


--
-- Name: detection_runs id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_runs ALTER COLUMN id SET DEFAULT nextval('public.detection_runs_id_seq'::regclass);


--
-- Name: diff_runs id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.diff_runs ALTER COLUMN id SET DEFAULT nextval('public.diff_runs_id_seq'::regclass);


--
-- Name: execution_campaigns id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_campaigns ALTER COLUMN id SET DEFAULT nextval('public.execution_campaigns_id_seq'::regclass);


--
-- Name: execution_checkpoints id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_checkpoints ALTER COLUMN id SET DEFAULT nextval('public.execution_checkpoints_id_seq'::regclass);


--
-- Name: execution_events id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_events ALTER COLUMN id SET DEFAULT nextval('public.execution_events_id_seq'::regclass);


--
-- Name: exploration_nodes id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_nodes ALTER COLUMN id SET DEFAULT nextval('public.exploration_nodes_id_seq'::regclass);


--
-- Name: explorations id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.explorations ALTER COLUMN id SET DEFAULT nextval('public.explorations_id_seq'::regclass);


--
-- Name: finding_retests id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_retests ALTER COLUMN id SET DEFAULT nextval('public.finding_retests_id_seq'::regclass);


--
-- Name: finding_traffic_bindings id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_traffic_bindings ALTER COLUMN id SET DEFAULT nextval('public.finding_traffic_bindings_id_seq'::regclass);


--
-- Name: finding_verifications id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_verifications ALTER COLUMN id SET DEFAULT nextval('public.finding_verifications_id_seq'::regclass);


--
-- Name: findings id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.findings ALTER COLUMN id SET DEFAULT nextval('public.findings_id_seq'::regclass);


--
-- Name: graph_entities id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_entities ALTER COLUMN id SET DEFAULT nextval('public.graph_entities_id_seq'::regclass);


--
-- Name: graph_events id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_events ALTER COLUMN id SET DEFAULT nextval('public.graph_events_id_seq'::regclass);


--
-- Name: graph_relationships id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_relationships ALTER COLUMN id SET DEFAULT nextval('public.graph_relationships_id_seq'::regclass);


--
-- Name: http_sequences id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.http_sequences ALTER COLUMN id SET DEFAULT nextval('public.http_sequences_id_seq'::regclass);


--
-- Name: intel_snapshots id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intel_snapshots ALTER COLUMN id SET DEFAULT nextval('public.intel_snapshots_id_seq'::regclass);


--
-- Name: intercept_pending id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intercept_pending ALTER COLUMN id SET DEFAULT nextval('public.intercept_pending_id_seq'::regclass);


--
-- Name: intercept_rules id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intercept_rules ALTER COLUMN id SET DEFAULT nextval('public.intercept_rules_id_seq'::regclass);


--
-- Name: llm_profiles id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_profiles ALTER COLUMN id SET DEFAULT nextval('public.llm_profiles_id_seq'::regclass);


--
-- Name: llm_records id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_records ALTER COLUMN id SET DEFAULT nextval('public.llm_records_id_seq'::regclass);


--
-- Name: llm_usage id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_usage ALTER COLUMN id SET DEFAULT nextval('public.llm_usage_id_seq'::regclass);


--
-- Name: mcp_servers id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.mcp_servers ALTER COLUMN id SET DEFAULT nextval('public.mcp_servers_id_seq'::regclass);


--
-- Name: mcp_tools_cache id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.mcp_tools_cache ALTER COLUMN id SET DEFAULT nextval('public.mcp_tools_cache_id_seq'::regclass);


--
-- Name: notification_channels id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_channels ALTER COLUMN id SET DEFAULT nextval('public.notification_channels_id_seq'::regclass);


--
-- Name: notification_deliveries id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_deliveries ALTER COLUMN id SET DEFAULT nextval('public.notification_deliveries_id_seq'::regclass);


--
-- Name: notification_events id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_events ALTER COLUMN id SET DEFAULT nextval('public.notification_events_id_seq'::regclass);


--
-- Name: oob_interactions id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.oob_interactions ALTER COLUMN id SET DEFAULT nextval('public.oob_interactions_id_seq'::regclass);


--
-- Name: operation_jobs id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.operation_jobs ALTER COLUMN id SET DEFAULT nextval('public.operation_jobs_id_seq'::regclass);


--
-- Name: password_resets id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.password_resets ALTER COLUMN id SET DEFAULT nextval('public.password_resets_id_seq'::regclass);


--
-- Name: payload_library id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.payload_library ALTER COLUMN id SET DEFAULT nextval('public.payload_library_id_seq'::regclass);


--
-- Name: remediation_events id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_events ALTER COLUMN id SET DEFAULT nextval('public.remediation_events_id_seq'::regclass);


--
-- Name: remediation_records id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_records ALTER COLUMN id SET DEFAULT nextval('public.remediation_records_id_seq'::regclass);


--
-- Name: remediation_retests id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_retests ALTER COLUMN id SET DEFAULT nextval('public.remediation_retests_id_seq'::regclass);


--
-- Name: remediation_verifications id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_verifications ALTER COLUMN id SET DEFAULT nextval('public.remediation_verifications_id_seq'::regclass);


--
-- Name: rsi_lessons id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lessons ALTER COLUMN id SET DEFAULT nextval('public.rsi_lessons_id_seq'::regclass);


--
-- Name: server_logs id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.server_logs ALTER COLUMN id SET DEFAULT nextval('public.server_logs_id_seq'::regclass);


--
-- Name: side_question_requests ordinal; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_requests ALTER COLUMN ordinal SET DEFAULT nextval('public.side_question_requests_ordinal_seq'::regclass);


--
-- Name: skill_usage id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.skill_usage ALTER COLUMN id SET DEFAULT nextval('public.skill_usage_id_seq'::regclass);


--
-- Name: strategy_decisions id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.strategy_decisions ALTER COLUMN id SET DEFAULT nextval('public.strategy_decisions_id_seq'::regclass);


--
-- Name: strategy_versions id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.strategy_versions ALTER COLUMN id SET DEFAULT nextval('public.strategy_versions_id_seq'::regclass);


--
-- Name: target_gate_exemption_log id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.target_gate_exemption_log ALTER COLUMN id SET DEFAULT nextval('public.target_gate_exemption_log_id_seq'::regclass);


--
-- Name: target_pins id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.target_pins ALTER COLUMN id SET DEFAULT nextval('public.target_pins_id_seq'::regclass);


--
-- Name: task_archives id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_archives ALTER COLUMN id SET DEFAULT nextval('public.task_archives_id_seq'::regclass);


--
-- Name: task_categories id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_categories ALTER COLUMN id SET DEFAULT nextval('public.task_categories_id_seq'::regclass);


--
-- Name: task_constraints id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_constraints ALTER COLUMN id SET DEFAULT nextval('public.task_constraints_id_seq'::regclass);


--
-- Name: task_credentials id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_credentials ALTER COLUMN id SET DEFAULT nextval('public.task_credentials_id_seq'::regclass);


--
-- Name: task_intercept_rules id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_intercept_rules ALTER COLUMN id SET DEFAULT nextval('public.task_intercept_rules_id_seq'::regclass);


--
-- Name: task_scope id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_scope ALTER COLUMN id SET DEFAULT nextval('public.task_scope_id_seq'::regclass);


--
-- Name: task_templates id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_templates ALTER COLUMN id SET DEFAULT nextval('public.task_templates_id_seq'::regclass);


--
-- Name: tasks id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks ALTER COLUMN id SET DEFAULT nextval('public.tasks_id_seq'::regclass);


--
-- Name: tool_runs id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tool_runs ALTER COLUMN id SET DEFAULT nextval('public.tool_runs_id_seq'::regclass);


--
-- Name: tool_usage id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tool_usage ALTER COLUMN id SET DEFAULT nextval('public.tool_usage_id_seq'::regclass);


--
-- Name: traffic_rewrite_rules id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.traffic_rewrite_rules ALTER COLUMN id SET DEFAULT nextval('public.traffic_rewrite_rules_id_seq'::regclass);


--
-- Name: users id; Type: DEFAULT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.users ALTER COLUMN id SET DEFAULT nextval('public.users_id_seq'::regclass);


--
-- Name: activity_outbox activity_outbox_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.activity_outbox
    ADD CONSTRAINT activity_outbox_pkey PRIMARY KEY (id);


--
-- Name: activity activity_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.activity
    ADD CONSTRAINT activity_pkey PRIMARY KEY (id);


--
-- Name: agent_prompt_vars agent_prompt_vars_agent_id_var_name_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompt_vars
    ADD CONSTRAINT agent_prompt_vars_agent_id_var_name_key UNIQUE (agent_id, var_name);


--
-- Name: agent_prompt_vars agent_prompt_vars_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompt_vars
    ADD CONSTRAINT agent_prompt_vars_pkey PRIMARY KEY (id);


--
-- Name: agent_prompts agent_prompts_agent_id_version_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompts
    ADD CONSTRAINT agent_prompts_agent_id_version_key UNIQUE (agent_id, version);


--
-- Name: agent_prompts agent_prompts_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompts
    ADD CONSTRAINT agent_prompts_pkey PRIMARY KEY (id);


--
-- Name: agent_skill_visibility agent_skill_visibility_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_skill_visibility
    ADD CONSTRAINT agent_skill_visibility_pkey PRIMARY KEY (agent_id, skill_name);


--
-- Name: agent_triggers agent_triggers_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_triggers
    ADD CONSTRAINT agent_triggers_pkey PRIMARY KEY (id);


--
-- Name: agent_visibility agent_visibility_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_visibility
    ADD CONSTRAINT agent_visibility_pkey PRIMARY KEY (agent_id, resource_kind, resource_id, mcp_tool_name);


--
-- Name: agents agents_key_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_key_key UNIQUE (key);


--
-- Name: agents agents_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_pkey PRIMARY KEY (id);


--
-- Name: asset_intercept_rules asset_intercept_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.asset_intercept_rules
    ADD CONSTRAINT asset_intercept_rules_pkey PRIMARY KEY (id);


--
-- Name: assets assets_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_pkey PRIMARY KEY (id);


--
-- Name: attack_path_events attack_path_events_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_path_events
    ADD CONSTRAINT attack_path_events_pkey PRIMARY KEY (id);


--
-- Name: attack_paths attack_paths_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_paths
    ADD CONSTRAINT attack_paths_pkey PRIMARY KEY (id);


--
-- Name: attack_paths attack_paths_task_id_signature_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_paths
    ADD CONSTRAINT attack_paths_task_id_signature_key UNIQUE (task_id, signature);


--
-- Name: browser_events browser_events_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.browser_events
    ADD CONSTRAINT browser_events_pkey PRIMARY KEY (id);


--
-- Name: browser_events browser_events_session_id_seq_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.browser_events
    ADD CONSTRAINT browser_events_session_id_seq_key UNIQUE (session_id, seq);


--
-- Name: browser_sessions browser_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_pkey PRIMARY KEY (id);


--
-- Name: companies companies_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.companies
    ADD CONSTRAINT companies_pkey PRIMARY KEY (id);


--
-- Name: company_scope company_scope_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.company_scope
    ADD CONSTRAINT company_scope_pkey PRIMARY KEY (id);


--
-- Name: conversation_activities conversation_activities_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.conversation_activities
    ADD CONSTRAINT conversation_activities_pkey PRIMARY KEY (id);


--
-- Name: conversations conversations_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.conversations
    ADD CONSTRAINT conversations_pkey PRIMARY KEY (id);


--
-- Name: coverage_ledger_history coverage_ledger_history_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.coverage_ledger_history
    ADD CONSTRAINT coverage_ledger_history_pkey PRIMARY KEY (id);


--
-- Name: coverage_ledger coverage_ledger_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.coverage_ledger
    ADD CONSTRAINT coverage_ledger_pkey PRIMARY KEY (id);


--
-- Name: coverage_ledger coverage_ledger_task_id_surface_risk_area_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.coverage_ledger
    ADD CONSTRAINT coverage_ledger_task_id_surface_risk_area_key UNIQUE (task_id, surface, risk_area);


--
-- Name: detection_connectors detection_connectors_name_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_connectors
    ADD CONSTRAINT detection_connectors_name_key UNIQUE (name);


--
-- Name: detection_connectors detection_connectors_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_connectors
    ADD CONSTRAINT detection_connectors_pkey PRIMARY KEY (id);


--
-- Name: detection_queries detection_queries_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_queries
    ADD CONSTRAINT detection_queries_pkey PRIMARY KEY (id);


--
-- Name: detection_runs detection_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_runs
    ADD CONSTRAINT detection_runs_pkey PRIMARY KEY (id);


--
-- Name: diff_runs diff_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.diff_runs
    ADD CONSTRAINT diff_runs_pkey PRIMARY KEY (id);


--
-- Name: epss_scores epss_scores_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.epss_scores
    ADD CONSTRAINT epss_scores_pkey PRIMARY KEY (cve);


--
-- Name: epss_sync epss_sync_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.epss_sync
    ADD CONSTRAINT epss_sync_pkey PRIMARY KEY (id);


--
-- Name: execution_campaigns execution_campaigns_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_campaigns
    ADD CONSTRAINT execution_campaigns_pkey PRIMARY KEY (id);


--
-- Name: execution_checkpoints execution_checkpoints_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_checkpoints
    ADD CONSTRAINT execution_checkpoints_pkey PRIMARY KEY (id);


--
-- Name: execution_events execution_events_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_events
    ADD CONSTRAINT execution_events_pkey PRIMARY KEY (id);


--
-- Name: exploitdb_entries exploitdb_entries_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploitdb_entries
    ADD CONSTRAINT exploitdb_entries_pkey PRIMARY KEY (edb_id);


--
-- Name: exploitdb_sync exploitdb_sync_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploitdb_sync
    ADD CONSTRAINT exploitdb_sync_pkey PRIMARY KEY (id);


--
-- Name: exploration_anchors exploration_anchors_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_pkey PRIMARY KEY (node_id, asset_id);


--
-- Name: exploration_edges exploration_edges_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_pkey PRIMARY KEY (exploration_id, src_id, rel, dst_id);


--
-- Name: exploration_nodes exploration_nodes_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_nodes
    ADD CONSTRAINT exploration_nodes_pkey PRIMARY KEY (id);


--
-- Name: explorations explorations_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.explorations
    ADD CONSTRAINT explorations_pkey PRIMARY KEY (id);


--
-- Name: finding_retests finding_retests_conversation_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_retests
    ADD CONSTRAINT finding_retests_conversation_id_key UNIQUE (conversation_id);


--
-- Name: finding_retests finding_retests_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_retests
    ADD CONSTRAINT finding_retests_pkey PRIMARY KEY (id);


--
-- Name: finding_traffic_bindings finding_traffic_bindings_finding_id_snapshot_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_traffic_bindings
    ADD CONSTRAINT finding_traffic_bindings_finding_id_snapshot_id_key UNIQUE (finding_id, snapshot_id);


--
-- Name: finding_traffic_bindings finding_traffic_bindings_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_traffic_bindings
    ADD CONSTRAINT finding_traffic_bindings_pkey PRIMARY KEY (id);


--
-- Name: finding_verifications finding_verifications_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_verifications
    ADD CONSTRAINT finding_verifications_pkey PRIMARY KEY (id);


--
-- Name: findings findings_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_pkey PRIMARY KEY (id);


--
-- Name: graph_entities graph_entities_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_entities
    ADD CONSTRAINT graph_entities_pkey PRIMARY KEY (id);


--
-- Name: graph_entities graph_entities_task_id_stable_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_entities
    ADD CONSTRAINT graph_entities_task_id_stable_id_key UNIQUE (task_id, stable_id);


--
-- Name: graph_events graph_events_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_events
    ADD CONSTRAINT graph_events_pkey PRIMARY KEY (id);


--
-- Name: graph_relationships graph_relationships_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_relationships
    ADD CONSTRAINT graph_relationships_pkey PRIMARY KEY (id);


--
-- Name: graph_relationships graph_relationships_task_id_src_entity_id_rel_type_dst_enti_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_relationships
    ADD CONSTRAINT graph_relationships_task_id_src_entity_id_rel_type_dst_enti_key UNIQUE (task_id, src_entity_id, rel_type, dst_entity_id);


--
-- Name: graph_relationships graph_relationships_task_id_stable_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_relationships
    ADD CONSTRAINT graph_relationships_task_id_stable_id_key UNIQUE (task_id, stable_id);


--
-- Name: http_sequences http_sequences_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.http_sequences
    ADD CONSTRAINT http_sequences_pkey PRIMARY KEY (id);


--
-- Name: intel_snapshots intel_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intel_snapshots
    ADD CONSTRAINT intel_snapshots_pkey PRIMARY KEY (id);


--
-- Name: intel_snapshots intel_snapshots_task_id_digest_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intel_snapshots
    ADD CONSTRAINT intel_snapshots_task_id_digest_key UNIQUE (task_id, digest);


--
-- Name: intercept_pending intercept_pending_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intercept_pending
    ADD CONSTRAINT intercept_pending_pkey PRIMARY KEY (id);


--
-- Name: intercept_rules intercept_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intercept_rules
    ADD CONSTRAINT intercept_rules_pkey PRIMARY KEY (id);


--
-- Name: kev_sync kev_sync_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.kev_sync
    ADD CONSTRAINT kev_sync_pkey PRIMARY KEY (id);


--
-- Name: kev_vulnerabilities kev_vulnerabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.kev_vulnerabilities
    ADD CONSTRAINT kev_vulnerabilities_pkey PRIMARY KEY (cve);


--
-- Name: llm_profile_health llm_profile_health_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_profile_health
    ADD CONSTRAINT llm_profile_health_pkey PRIMARY KEY (profile_id);


--
-- Name: llm_profiles llm_profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_profiles
    ADD CONSTRAINT llm_profiles_pkey PRIMARY KEY (id);


--
-- Name: llm_records llm_records_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_records
    ADD CONSTRAINT llm_records_pkey PRIMARY KEY (id);


--
-- Name: llm_usage llm_usage_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_usage
    ADD CONSTRAINT llm_usage_pkey PRIMARY KEY (id);


--
-- Name: main_sessions main_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.main_sessions
    ADD CONSTRAINT main_sessions_pkey PRIMARY KEY (exploration_id, seq);


--
-- Name: mcp_servers mcp_servers_name_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_name_key UNIQUE (name);


--
-- Name: mcp_servers mcp_servers_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_pkey PRIMARY KEY (id);


--
-- Name: mcp_tools_cache mcp_tools_cache_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.mcp_tools_cache
    ADD CONSTRAINT mcp_tools_cache_pkey PRIMARY KEY (id);


--
-- Name: mcp_tools_cache mcp_tools_cache_server_id_tool_name_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.mcp_tools_cache
    ADD CONSTRAINT mcp_tools_cache_server_id_tool_name_key UNIQUE (server_id, tool_name);


--
-- Name: notification_channels notification_channels_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_channels
    ADD CONSTRAINT notification_channels_pkey PRIMARY KEY (id);


--
-- Name: notification_deliveries notification_deliveries_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_deliveries
    ADD CONSTRAINT notification_deliveries_pkey PRIMARY KEY (id);


--
-- Name: notification_events notification_events_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_events
    ADD CONSTRAINT notification_events_pkey PRIMARY KEY (id);


--
-- Name: nvd_cve_cpes nvd_cve_cpes_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.nvd_cve_cpes
    ADD CONSTRAINT nvd_cve_cpes_pkey PRIMARY KEY (cve, part, vendor, product, version, version_start_incl, version_start_excl, version_end_incl, version_end_excl);


--
-- Name: nvd_cves nvd_cves_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.nvd_cves
    ADD CONSTRAINT nvd_cves_pkey PRIMARY KEY (cve);


--
-- Name: nvd_sync nvd_sync_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.nvd_sync
    ADD CONSTRAINT nvd_sync_pkey PRIMARY KEY (id);


--
-- Name: oob_interactions oob_interactions_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.oob_interactions
    ADD CONSTRAINT oob_interactions_pkey PRIMARY KEY (id);


--
-- Name: operation_jobs operation_jobs_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.operation_jobs
    ADD CONSTRAINT operation_jobs_pkey PRIMARY KEY (id);


--
-- Name: password_resets password_resets_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.password_resets
    ADD CONSTRAINT password_resets_pkey PRIMARY KEY (id);


--
-- Name: password_resets password_resets_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.password_resets
    ADD CONSTRAINT password_resets_token_hash_key UNIQUE (token_hash);


--
-- Name: payload_library payload_library_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.payload_library
    ADD CONSTRAINT payload_library_pkey PRIMARY KEY (id);


--
-- Name: remediation_events remediation_events_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_events
    ADD CONSTRAINT remediation_events_pkey PRIMARY KEY (id);


--
-- Name: remediation_records remediation_records_finding_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_records
    ADD CONSTRAINT remediation_records_finding_id_key UNIQUE (finding_id);


--
-- Name: remediation_records remediation_records_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_records
    ADD CONSTRAINT remediation_records_pkey PRIMARY KEY (id);


--
-- Name: remediation_retests remediation_retests_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_retests
    ADD CONSTRAINT remediation_retests_pkey PRIMARY KEY (id);


--
-- Name: remediation_verifications remediation_verifications_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_verifications
    ADD CONSTRAINT remediation_verifications_pkey PRIMARY KEY (id);


--
-- Name: rsi_lesson_evidence rsi_lesson_evidence_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lesson_evidence
    ADD CONSTRAINT rsi_lesson_evidence_pkey PRIMARY KEY (lesson_id, source_kind, source_id);


--
-- Name: rsi_lesson_usage rsi_lesson_usage_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lesson_usage
    ADD CONSTRAINT rsi_lesson_usage_pkey PRIMARY KEY (lesson_id, task_id, mode);


--
-- Name: rsi_lessons rsi_lessons_dedupe_key_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lessons
    ADD CONSTRAINT rsi_lessons_dedupe_key_key UNIQUE (dedupe_key);


--
-- Name: rsi_lessons rsi_lessons_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lessons
    ADD CONSTRAINT rsi_lessons_pkey PRIMARY KEY (id);


--
-- Name: scheduler_state scheduler_state_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.scheduler_state
    ADD CONSTRAINT scheduler_state_pkey PRIMARY KEY (key);


--
-- Name: schema_migrations schema_migrations_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (version);


--
-- Name: server_logs server_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.server_logs
    ADD CONSTRAINT server_logs_pkey PRIMARY KEY (id);


--
-- Name: settings settings_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.settings
    ADD CONSTRAINT settings_pkey PRIMARY KEY (key);


--
-- Name: side_question_requests side_question_requests_ordinal_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_requests
    ADD CONSTRAINT side_question_requests_ordinal_key UNIQUE (ordinal);


--
-- Name: side_question_requests side_question_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_requests
    ADD CONSTRAINT side_question_requests_pkey PRIMARY KEY (id);


--
-- Name: side_question_requests side_question_requests_session_key_generation_client_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_requests
    ADD CONSTRAINT side_question_requests_session_key_generation_client_id_key UNIQUE (session_key, generation, client_id);


--
-- Name: side_question_sessions side_question_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_sessions
    ADD CONSTRAINT side_question_sessions_pkey PRIMARY KEY (session_key);


--
-- Name: skill_usage skill_usage_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.skill_usage
    ADD CONSTRAINT skill_usage_pkey PRIMARY KEY (id);


--
-- Name: strategy_decisions strategy_decisions_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.strategy_decisions
    ADD CONSTRAINT strategy_decisions_pkey PRIMARY KEY (id);


--
-- Name: strategy_versions strategy_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.strategy_versions
    ADD CONSTRAINT strategy_versions_pkey PRIMARY KEY (id);


--
-- Name: strategy_versions strategy_versions_task_id_version_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.strategy_versions
    ADD CONSTRAINT strategy_versions_task_id_version_key UNIQUE (task_id, version);


--
-- Name: target_gate_exemption_log target_gate_exemption_log_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.target_gate_exemption_log
    ADD CONSTRAINT target_gate_exemption_log_pkey PRIMARY KEY (id);


--
-- Name: target_pins target_pins_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.target_pins
    ADD CONSTRAINT target_pins_pkey PRIMARY KEY (id);


--
-- Name: task_archives task_archives_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_archives
    ADD CONSTRAINT task_archives_pkey PRIMARY KEY (id);


--
-- Name: task_archives task_archives_task_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_archives
    ADD CONSTRAINT task_archives_task_id_key UNIQUE (task_id);


--
-- Name: task_asset_links task_asset_links_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_asset_links
    ADD CONSTRAINT task_asset_links_pkey PRIMARY KEY (task_id, asset_id);


--
-- Name: task_categories task_categories_nkey_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_categories
    ADD CONSTRAINT task_categories_nkey_key UNIQUE (nkey);


--
-- Name: task_categories task_categories_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_categories
    ADD CONSTRAINT task_categories_pkey PRIMARY KEY (id);


--
-- Name: task_constraints task_constraints_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_constraints
    ADD CONSTRAINT task_constraints_pkey PRIMARY KEY (id);


--
-- Name: task_credentials task_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_credentials
    ADD CONSTRAINT task_credentials_pkey PRIMARY KEY (id);


--
-- Name: task_credentials task_credentials_task_id_domain_username_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_credentials
    ADD CONSTRAINT task_credentials_task_id_domain_username_key UNIQUE (task_id, domain, username);


--
-- Name: task_cve_intel_snapshots task_cve_intel_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_cve_intel_snapshots
    ADD CONSTRAINT task_cve_intel_snapshots_pkey PRIMARY KEY (task_id);


--
-- Name: task_intercept_rules task_intercept_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_intercept_rules
    ADD CONSTRAINT task_intercept_rules_pkey PRIMARY KEY (id);


--
-- Name: task_llm_profiles task_llm_profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_llm_profiles
    ADD CONSTRAINT task_llm_profiles_pkey PRIMARY KEY (task_id, profile_id);


--
-- Name: task_llm_profiles task_llm_profiles_task_id_position_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_llm_profiles
    ADD CONSTRAINT task_llm_profiles_task_id_position_key UNIQUE (task_id, "position");


--
-- Name: task_relations task_relations_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_relations
    ADD CONSTRAINT task_relations_pkey PRIMARY KEY (task_id, source_task_id);


--
-- Name: task_scope task_scope_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_scope
    ADD CONSTRAINT task_scope_pkey PRIMARY KEY (id);


--
-- Name: task_templates task_templates_nkey_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_templates
    ADD CONSTRAINT task_templates_nkey_key UNIQUE (nkey);


--
-- Name: task_templates task_templates_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_templates
    ADD CONSTRAINT task_templates_pkey PRIMARY KEY (id);


--
-- Name: tasks tasks_exploration_id_key; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_exploration_id_key UNIQUE (exploration_id);


--
-- Name: tasks tasks_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_pkey PRIMARY KEY (id);


--
-- Name: tool_modules tool_modules_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tool_modules
    ADD CONSTRAINT tool_modules_pkey PRIMARY KEY (tool_id);


--
-- Name: tool_runs tool_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tool_runs
    ADD CONSTRAINT tool_runs_pkey PRIMARY KEY (id);


--
-- Name: tool_usage tool_usage_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tool_usage
    ADD CONSTRAINT tool_usage_pkey PRIMARY KEY (id);


--
-- Name: tools tools_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tools
    ADD CONSTRAINT tools_pkey PRIMARY KEY (key);


--
-- Name: traffic_evidence_snapshots traffic_evidence_snapshots_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.traffic_evidence_snapshots
    ADD CONSTRAINT traffic_evidence_snapshots_pkey PRIMARY KEY (id);


--
-- Name: traffic_rewrite_rules traffic_rewrite_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.traffic_rewrite_rules
    ADD CONSTRAINT traffic_rewrite_rules_pkey PRIMARY KEY (id);


--
-- Name: company_scope uq_sv2_domain; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.company_scope
    ADD CONSTRAINT uq_sv2_domain UNIQUE (company_id, domain);


--
-- Name: company_scope uq_sv2_net; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.company_scope
    ADD CONSTRAINT uq_sv2_net UNIQUE (company_id, net);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
-- Name: activity_outbox_exploration_idx; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX activity_outbox_exploration_idx ON public.activity_outbox USING btree (exploration_id, id);


--
-- Name: epss_scores_percentile; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX epss_scores_percentile ON public.epss_scores USING btree (percentile DESC);


--
-- Name: exploitdb_entries_cve_gin; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX exploitdb_entries_cve_gin ON public.exploitdb_entries USING gin (cve_ids);


--
-- Name: exploitdb_entries_kind_type; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX exploitdb_entries_kind_type ON public.exploitdb_entries USING btree (kind, type);


--
-- Name: exploitdb_entries_platform; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX exploitdb_entries_platform ON public.exploitdb_entries USING btree (platform);


--
-- Name: exploitdb_entries_published; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX exploitdb_entries_published ON public.exploitdb_entries USING btree (date_published DESC NULLS LAST);


--
-- Name: idx_act_latest; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_act_latest ON public.activity USING btree (exploration_id, created_at DESC);


--
-- Name: idx_act_main_seg; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_act_main_seg ON public.activity USING btree (exploration_id, main_seg, id) WHERE (worker = 'mainagent'::text);


--
-- Name: idx_act_node; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_act_node ON public.activity USING btree (exploration_id, node_id, id);


--
-- Name: idx_act_result_usage; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_act_result_usage ON public.activity USING btree (exploration_id) INCLUDE (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens) WHERE (kind = 'result'::text);


--
-- Name: idx_act_since; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_act_since ON public.activity USING btree (exploration_id, id);


--
-- Name: idx_act_tool_call; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_act_tool_call ON public.activity USING btree (exploration_id, tool_use_id, id) WHERE (kind = ANY (ARRAY['tool_use'::text, 'tool_result'::text]));


--
-- Name: idx_act_worker; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_act_worker ON public.activity USING btree (exploration_id, worker, id);


--
-- Name: idx_agent_triggers_agent; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_agent_triggers_agent ON public.agent_triggers USING btree (agent_key);


--
-- Name: idx_agents_llm_profile; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_agents_llm_profile ON public.agents USING btree (llm_profile_id) WHERE (llm_profile_id IS NOT NULL);


--
-- Name: idx_anchor_asset; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_anchor_asset ON public.exploration_anchors USING btree (asset_id);


--
-- Name: idx_askv_skill; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_askv_skill ON public.agent_skill_visibility USING btree (skill_name);


--
-- Name: idx_asset_intercept_enabled; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_asset_intercept_enabled ON public.asset_intercept_rules USING btree (enabled);


--
-- Name: idx_attack_path_events_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_attack_path_events_task ON public.attack_path_events USING btree (task_id, id DESC);


--
-- Name: idx_attack_paths_state; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_attack_paths_state ON public.attack_paths USING btree (task_id, state);


--
-- Name: idx_attack_paths_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_attack_paths_task ON public.attack_paths USING btree (task_id, risk DESC);


--
-- Name: idx_av2_bound_domains; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_bound_domains ON public.assets USING gin (bound_domains) WHERE (type = 'ip'::text);


--
-- Name: idx_av2_c_segment; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_c_segment ON public.assets USING gist (c_segment inet_ops) WHERE (c_segment IS NOT NULL);


--
-- Name: idx_av2_company; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_company ON public.assets USING btree (company_id) WHERE (company_id IS NOT NULL);


--
-- Name: idx_av2_company_type; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_company_type ON public.assets USING btree (company_id, type) WHERE (company_id IS NOT NULL);


--
-- Name: idx_av2_domain; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_domain ON public.assets USING btree (domain) WHERE (domain IS NOT NULL);


--
-- Name: idx_av2_ip; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_ip ON public.assets USING btree (ip) WHERE (ip IS NOT NULL);


--
-- Name: idx_av2_last_seen; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_last_seen ON public.assets USING btree (last_seen DESC);


--
-- Name: idx_av2_open_ports; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_open_ports ON public.assets USING gin (open_ports) WHERE (type = 'ip'::text);


--
-- Name: idx_av2_root_domain; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_root_domain ON public.assets USING btree (root_domain) WHERE (root_domain IS NOT NULL);


--
-- Name: idx_av2_task_ids; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_task_ids ON public.assets USING gin (task_ids);


--
-- Name: idx_av2_technologies; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_technologies ON public.assets USING gin (technologies) WHERE (type = 'service'::text);


--
-- Name: idx_av2_type_seen; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_av2_type_seen ON public.assets USING btree (type, last_seen DESC);


--
-- Name: idx_browser_events_session_seq; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_browser_events_session_seq ON public.browser_events USING btree (session_id, seq);


--
-- Name: idx_browser_sessions_owner_created; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_browser_sessions_owner_created ON public.browser_sessions USING btree (owner_user_id, created_at DESC);


--
-- Name: idx_browser_sessions_task_created; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_browser_sessions_task_created ON public.browser_sessions USING btree (task_id, created_at DESC);


--
-- Name: idx_companies_nkey; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_companies_nkey ON public.companies USING btree (nkey);


--
-- Name: idx_companies_owner; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_companies_owner ON public.companies USING btree (owner_user_id) WHERE (owner_user_id IS NOT NULL);


--
-- Name: idx_conv_act; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_conv_act ON public.conversation_activities USING btree (conversation_id, id);


--
-- Name: idx_conv_act_tool_call; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_conv_act_tool_call ON public.conversation_activities USING btree (conversation_id, tool_use_id, id) WHERE (kind = ANY (ARRAY['tool_use'::text, 'tool_result'::text]));


--
-- Name: idx_conversations_llm_profile; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_conversations_llm_profile ON public.conversations USING btree (llm_profile_id) WHERE (llm_profile_id IS NOT NULL);


--
-- Name: idx_conversations_owner; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_conversations_owner ON public.conversations USING btree (owner_user_id) WHERE (owner_user_id IS NOT NULL);


--
-- Name: idx_conversations_pinned; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_conversations_pinned ON public.conversations USING btree (pinned_at DESC) WHERE (pinned_at IS NOT NULL);


--
-- Name: idx_coverage_ledger_history_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_coverage_ledger_history_task ON public.coverage_ledger_history USING btree (task_id, id);


--
-- Name: idx_detection_queries_connector; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_detection_queries_connector ON public.detection_queries USING btree (connector_name, id DESC);


--
-- Name: idx_detection_queries_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_detection_queries_task ON public.detection_queries USING btree (task_id, id DESC);


--
-- Name: idx_detection_runs_scenario; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_detection_runs_scenario ON public.detection_runs USING btree (task_id, scenario_id, id DESC);


--
-- Name: idx_detection_runs_status; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_detection_runs_status ON public.detection_runs USING btree (task_id, status);


--
-- Name: idx_detection_runs_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_detection_runs_task ON public.detection_runs USING btree (task_id, id DESC);


--
-- Name: idx_diff_runs_exp; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_diff_runs_exp ON public.diff_runs USING btree (exploration_id, id DESC);


--
-- Name: idx_diff_runs_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_diff_runs_task ON public.diff_runs USING btree (task_id, id DESC);


--
-- Name: idx_execution_campaigns_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_execution_campaigns_task ON public.execution_campaigns USING btree (task_id, id DESC);


--
-- Name: idx_execution_checkpoints_campaign; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_execution_checkpoints_campaign ON public.execution_checkpoints USING btree (campaign_id, id DESC);


--
-- Name: idx_execution_events_campaign; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_execution_events_campaign ON public.execution_events USING btree (campaign_id, id DESC);


--
-- Name: idx_execution_events_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_execution_events_task ON public.execution_events USING btree (task_id, id DESC);


--
-- Name: idx_expedges_dst; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_expedges_dst ON public.exploration_edges USING btree (dst_id, rel);


--
-- Name: idx_expedges_src; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_expedges_src ON public.exploration_edges USING btree (src_id, rel);


--
-- Name: idx_expnodes_frontier; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_expnodes_frontier ON public.exploration_nodes USING btree (exploration_id, priority DESC) WHERE ((kind = 'intent'::text) AND (state = 'open'::text));


--
-- Name: idx_expnodes_part; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_expnodes_part ON public.exploration_nodes USING btree (exploration_id, kind);


--
-- Name: idx_finding_retests_active; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX idx_finding_retests_active ON public.finding_retests USING btree (finding_id) WHERE (status = ANY (ARRAY['pending'::text, 'running'::text]));


--
-- Name: idx_finding_retests_history; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_finding_retests_history ON public.finding_retests USING btree (finding_id, id DESC);


--
-- Name: idx_finding_traffic_order; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_finding_traffic_order ON public.finding_traffic_bindings USING btree (finding_id, "position", id);


--
-- Name: idx_finding_traffic_snapshot; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_finding_traffic_snapshot ON public.finding_traffic_bindings USING btree (snapshot_id);


--
-- Name: idx_finding_verifications_history; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_finding_verifications_history ON public.finding_verifications USING btree (finding_id, id DESC);


--
-- Name: idx_finding_verifications_outcome; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_finding_verifications_outcome ON public.finding_verifications USING btree (outcome, created_at DESC);


--
-- Name: idx_finding_verifications_state; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_finding_verifications_state ON public.finding_verifications USING btree (state, created_at DESC);


--
-- Name: idx_findings_asset_ids; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_findings_asset_ids ON public.findings USING gin (asset_ids jsonb_path_ops);


--
-- Name: idx_findings_dedup_key; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX idx_findings_dedup_key ON public.findings USING btree (dedup_key) WHERE (dedup_key IS NOT NULL);


--
-- Name: idx_findings_report_state; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_findings_report_state ON public.findings USING btree (report_state, created_at DESC);


--
-- Name: idx_findings_status; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_findings_status ON public.findings USING btree (status, created_at DESC);


--
-- Name: idx_findings_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_findings_task ON public.findings USING btree (task_id, created_at DESC);


--
-- Name: idx_findings_time; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_findings_time ON public.findings USING btree (created_at DESC);


--
-- Name: idx_graph_entities_task_kind; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_entities_task_kind ON public.graph_entities USING btree (task_id, kind);


--
-- Name: idx_graph_entities_task_seen; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_entities_task_seen ON public.graph_entities USING btree (task_id, last_seen DESC);


--
-- Name: idx_graph_entities_task_state; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_entities_task_state ON public.graph_entities USING btree (task_id, state);


--
-- Name: idx_graph_events_stable; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_events_stable ON public.graph_events USING btree (task_id, stable_id, id DESC);


--
-- Name: idx_graph_events_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_events_task ON public.graph_events USING btree (task_id, id DESC);


--
-- Name: idx_graph_relationships_task_dst; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_relationships_task_dst ON public.graph_relationships USING btree (task_id, dst_entity_id);


--
-- Name: idx_graph_relationships_task_src; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_relationships_task_src ON public.graph_relationships USING btree (task_id, src_entity_id);


--
-- Name: idx_graph_relationships_task_state; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_relationships_task_state ON public.graph_relationships USING btree (task_id, state);


--
-- Name: idx_graph_relationships_task_type; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_graph_relationships_task_type ON public.graph_relationships USING btree (task_id, rel_type);


--
-- Name: idx_http_sequences_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_http_sequences_task ON public.http_sequences USING btree (task_id, id DESC);


--
-- Name: idx_intel_snapshots_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_intel_snapshots_task ON public.intel_snapshots USING btree (task_id, id DESC);


--
-- Name: idx_intercept_pending_status; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_intercept_pending_status ON public.intercept_pending USING btree (status, created_at DESC);


--
-- Name: idx_intercept_pending_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_intercept_pending_task ON public.intercept_pending USING btree (task_id, created_at DESC);


--
-- Name: idx_llm_records_session; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_llm_records_session ON public.llm_records USING btree (session_id);


--
-- Name: idx_llm_records_ts; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_llm_records_ts ON public.llm_records USING btree (ts);


--
-- Name: idx_llm_usage_exp; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_llm_usage_exp ON public.llm_usage USING btree (exploration_id);


--
-- Name: idx_llm_usage_model; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_llm_usage_model ON public.llm_usage USING btree (task_id, model);


--
-- Name: idx_llm_usage_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_llm_usage_task ON public.llm_usage USING btree (task_id);


--
-- Name: idx_llm_usage_ts; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_llm_usage_ts ON public.llm_usage USING btree (ts);


--
-- Name: idx_notification_deliveries_batch; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_notification_deliveries_batch ON public.notification_deliveries USING btree (batch_id) WHERE (batch_id IS NOT NULL);


--
-- Name: idx_notification_deliveries_channel; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_notification_deliveries_channel ON public.notification_deliveries USING btree (channel_id, id DESC);


--
-- Name: idx_notification_deliveries_due; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_notification_deliveries_due ON public.notification_deliveries USING btree (next_attempt_at) WHERE (state = 'pending'::text);


--
-- Name: idx_notification_deliveries_history; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_notification_deliveries_history ON public.notification_deliveries USING btree (id DESC);


--
-- Name: idx_notification_events_pending; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_notification_events_pending ON public.notification_events USING btree (id) WHERE (NOT fanned_out);


--
-- Name: idx_oob_interactions_received; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_oob_interactions_received ON public.oob_interactions USING btree (received_at);


--
-- Name: idx_oob_interactions_token; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_oob_interactions_token ON public.oob_interactions USING btree (token, received_at DESC);


--
-- Name: idx_operation_jobs_status; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_operation_jobs_status ON public.operation_jobs USING btree (status, created_at DESC);


--
-- Name: idx_operation_jobs_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_operation_jobs_task ON public.operation_jobs USING btree (task_id, id DESC);


--
-- Name: idx_password_resets_user; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_password_resets_user ON public.password_resets USING btree (user_id);


--
-- Name: idx_payload_library_class; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_payload_library_class ON public.payload_library USING btree (class);


--
-- Name: idx_payload_library_source; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_payload_library_source ON public.payload_library USING btree (source);


--
-- Name: idx_remediation_events_record; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_events_record ON public.remediation_events USING btree (record_id, id DESC);


--
-- Name: idx_remediation_events_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_events_task ON public.remediation_events USING btree (task_id, id DESC);


--
-- Name: idx_remediation_records_state; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_records_state ON public.remediation_records USING btree (task_id, state);


--
-- Name: idx_remediation_records_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_records_task ON public.remediation_records USING btree (task_id, updated_at DESC);


--
-- Name: idx_remediation_retests_due; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_retests_due ON public.remediation_retests USING btree (next_run_at) WHERE (state = ANY (ARRAY['scheduled'::text, 'ready'::text]));


--
-- Name: idx_remediation_retests_finding; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_retests_finding ON public.remediation_retests USING btree (finding_id, created_at DESC);


--
-- Name: idx_remediation_retests_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_retests_task ON public.remediation_retests USING btree (task_id, created_at DESC);


--
-- Name: idx_remediation_verifications_record; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_remediation_verifications_record ON public.remediation_verifications USING btree (record_id, id DESC);


--
-- Name: idx_rsi_lessons_kind; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_rsi_lessons_kind ON public.rsi_lessons USING btree (kind, updated_at DESC);


--
-- Name: idx_rsi_lessons_scope; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_rsi_lessons_scope ON public.rsi_lessons USING btree (company_id, category_id, status);


--
-- Name: idx_server_logs_id; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_server_logs_id ON public.server_logs USING btree (id DESC);


--
-- Name: idx_side_request_running; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX idx_side_request_running ON public.side_question_requests USING btree (session_key) WHERE (status = 'running'::text);


--
-- Name: idx_side_requests_history; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_side_requests_history ON public.side_question_requests USING btree (session_key, ordinal DESC);


--
-- Name: idx_side_sessions_conv; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_side_sessions_conv ON public.side_question_sessions USING btree (conversation_id);


--
-- Name: idx_side_sessions_exp; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_side_sessions_exp ON public.side_question_sessions USING btree (exploration_id);


--
-- Name: idx_side_sessions_intent; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_side_sessions_intent ON public.side_question_sessions USING btree (intent_id);


--
-- Name: idx_side_sessions_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_side_sessions_task ON public.side_question_sessions USING btree (task_id);


--
-- Name: idx_skill_usage_skill; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_skill_usage_skill ON public.skill_usage USING btree (skill, ts DESC);


--
-- Name: idx_skill_usage_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_skill_usage_task ON public.skill_usage USING btree (task_id);


--
-- Name: idx_strategy_decisions_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_strategy_decisions_task ON public.strategy_decisions USING btree (task_id, id DESC);


--
-- Name: idx_strategy_versions_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_strategy_versions_task ON public.strategy_versions USING btree (task_id, version DESC);


--
-- Name: idx_sv2_company; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_sv2_company ON public.company_scope USING btree (company_id);


--
-- Name: idx_sv2_domain; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_sv2_domain ON public.company_scope USING btree (domain) WHERE (kind = 'domain'::text);


--
-- Name: idx_sv2_icp; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_sv2_icp ON public.company_scope USING btree (value) WHERE (kind = 'icp'::text);


--
-- Name: idx_sv2_net; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_sv2_net ON public.company_scope USING gist (net inet_ops) WHERE (kind = ANY (ARRAY['ip'::text, 'cidr'::text]));


--
-- Name: idx_target_pins_scope; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_target_pins_scope ON public.target_pins USING btree (task_id, conversation_id, status);


--
-- Name: idx_task_archives_archived; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_archives_archived ON public.task_archives USING btree (archived_at DESC, id DESC);


--
-- Name: idx_task_archives_owner; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_archives_owner ON public.task_archives USING btree (owner_user_id) WHERE (owner_user_id IS NOT NULL);


--
-- Name: idx_task_archives_sources; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_archives_sources ON public.task_archives USING gin (source_task_ids);


--
-- Name: idx_task_archives_state; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_archives_state ON public.task_archives USING btree (state, requested_at, id);


--
-- Name: idx_task_asset_links_asset; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_asset_links_asset ON public.task_asset_links USING btree (asset_id, task_id);


--
-- Name: idx_task_asset_links_node; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_asset_links_node ON public.task_asset_links USING btree (source_node_id) WHERE (source_node_id IS NOT NULL);


--
-- Name: idx_task_categories_name; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_categories_name ON public.task_categories USING btree (name, id);


--
-- Name: idx_task_constraints_exp; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_constraints_exp ON public.task_constraints USING btree (exploration_id);


--
-- Name: idx_task_intercept_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_intercept_task ON public.task_intercept_rules USING btree (task_id);


--
-- Name: idx_task_llm_profiles_order; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_llm_profiles_order ON public.task_llm_profiles USING btree (task_id, "position");


--
-- Name: idx_task_llm_profiles_profile; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_llm_profiles_profile ON public.task_llm_profiles USING btree (profile_id, task_id);


--
-- Name: idx_task_relations_source; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_relations_source ON public.task_relations USING btree (source_task_id);


--
-- Name: idx_task_templates_updated; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_task_templates_updated ON public.task_templates USING btree (updated_at DESC, id DESC);


--
-- Name: idx_tasks_active_llm_profile; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_active_llm_profile ON public.tasks USING btree (active_llm_profile_id) WHERE (active_llm_profile_id IS NOT NULL);


--
-- Name: idx_tasks_alive; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_alive ON public.tasks USING btree (created_at DESC) WHERE (deleted_at IS NULL);


--
-- Name: idx_tasks_archived; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_archived ON public.tasks USING btree (archived_at DESC) WHERE (archived_at IS NOT NULL);


--
-- Name: idx_tasks_category; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_category ON public.tasks USING btree (category_id, created_at DESC) WHERE ((deleted_at IS NULL) AND (category_id IS NOT NULL));


--
-- Name: idx_tasks_llm_profile; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_llm_profile ON public.tasks USING btree (llm_profile_id) WHERE (llm_profile_id IS NOT NULL);


--
-- Name: idx_tasks_owner; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_owner ON public.tasks USING btree (owner_user_id) WHERE (owner_user_id IS NOT NULL);


--
-- Name: idx_tasks_pinned; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_pinned ON public.tasks USING btree (pinned_at DESC) WHERE ((deleted_at IS NULL) AND (pinned_at IS NOT NULL));


--
-- Name: idx_tasks_status; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tasks_status ON public.tasks USING btree (status) WHERE (deleted_at IS NULL);


--
-- Name: idx_tool_runs_status; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tool_runs_status ON public.tool_runs USING btree (status, created_at DESC);


--
-- Name: idx_tool_runs_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tool_runs_task ON public.tool_runs USING btree (task_id, id DESC);


--
-- Name: idx_tool_runs_tool; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tool_runs_tool ON public.tool_runs USING btree (tool_id, id DESC);


--
-- Name: idx_tool_usage_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tool_usage_task ON public.tool_usage USING btree (task_id);


--
-- Name: idx_tool_usage_tool; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_tool_usage_tool ON public.tool_usage USING btree (tool_key, ts DESC);


--
-- Name: idx_ts_company; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_ts_company ON public.task_scope USING btree (company_id) WHERE (kind = 'company'::text);


--
-- Name: idx_ts_domain; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_ts_domain ON public.task_scope USING btree (domain) WHERE (kind = ANY (ARRAY['root_domain'::text, 'subdomain'::text]));


--
-- Name: idx_ts_icp; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_ts_icp ON public.task_scope USING btree (value) WHERE (kind = 'icp'::text);


--
-- Name: idx_ts_net; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_ts_net ON public.task_scope USING gist (net inet_ops) WHERE (kind = ANY (ARRAY['ip'::text, 'cidr'::text]));


--
-- Name: idx_vis_resource; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX idx_vis_resource ON public.agent_visibility USING btree (resource_kind, resource_id);


--
-- Name: kev_due_date; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX kev_due_date ON public.kev_vulnerabilities USING btree (due_date DESC NULLS LAST);


--
-- Name: nvd_cve_cpes_product; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX nvd_cve_cpes_product ON public.nvd_cve_cpes USING btree (product);


--
-- Name: nvd_cve_cpes_vendor_product; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX nvd_cve_cpes_vendor_product ON public.nvd_cve_cpes USING btree (vendor, product);


--
-- Name: nvd_cves_description_trgm; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX nvd_cves_description_trgm ON public.nvd_cves USING gin (to_tsvector('simple'::regconfig, description));


--
-- Name: nvd_cves_last_modified; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX nvd_cves_last_modified ON public.nvd_cves USING btree (last_modified DESC NULLS LAST);


--
-- Name: nvd_cves_score; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX nvd_cves_score ON public.nvd_cves USING btree (cvss_score DESC NULLS LAST);


--
-- Name: nvd_cves_severity; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX nvd_cves_severity ON public.nvd_cves USING btree (cvss_severity);


--
-- Name: task_cve_intel_snapshots_generated; Type: INDEX; Schema: public; Owner: artex
--

CREATE INDEX task_cve_intel_snapshots_generated ON public.task_cve_intel_snapshots USING btree (generated_at DESC);


--
-- Name: uq_av2_app_bundle; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_app_bundle ON public.assets USING btree (bundle_id) WHERE ((type = 'app'::text) AND (bundle_id IS NOT NULL));


--
-- Name: uq_av2_app_name; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_app_name ON public.assets USING btree (app_name) WHERE ((type = 'app'::text) AND (bundle_id IS NULL));


--
-- Name: uq_av2_endpoint; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_endpoint ON public.assets USING btree (url, method) WHERE (type = 'endpoint'::text);


--
-- Name: uq_av2_ip; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_ip ON public.assets USING btree (ip) WHERE (type = 'ip'::text);


--
-- Name: uq_av2_root_domain; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_root_domain ON public.assets USING btree (domain) WHERE (type = 'root_domain'::text);


--
-- Name: uq_av2_service_http; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_service_http ON public.assets USING btree (url) WHERE ((type = 'service'::text) AND (service_type = 'http'::text));


--
-- Name: uq_av2_service_other; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_service_other ON public.assets USING btree (COALESCE(domain, ''::text), COALESCE(ip, ''::text), port, service_name) WHERE ((type = 'service'::text) AND (service_type = 'other'::text));


--
-- Name: uq_av2_subdomain; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_av2_subdomain ON public.assets USING btree (domain, COALESCE(record_type, ''::text)) WHERE (type = 'subdomain'::text);


--
-- Name: uq_browser_sessions_active_task; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_browser_sessions_active_task ON public.browser_sessions USING btree (task_id) WHERE (status = ANY (ARRAY['starting'::text, 'running'::text]));


--
-- Name: uq_companies_owner_nkey; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_companies_owner_nkey ON public.companies USING btree (COALESCE(owner_user_id, (0)::bigint), nkey);


--
-- Name: uq_execution_campaign_active; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_execution_campaign_active ON public.execution_campaigns USING btree (task_id) WHERE (state = ANY (ARRAY['created'::text, 'ready'::text, 'running'::text, 'waiting_approval'::text, 'paused'::text, 'stopping'::text]));


--
-- Name: uq_intercept_pending_target; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_intercept_pending_target ON public.intercept_pending USING btree (COALESCE(task_id, ''::text), COALESCE(conversation_id, (0)::bigint), target_key) WHERE ((status = 'pending'::text) AND (target_key IS NOT NULL));


--
-- Name: uq_llm_one_default; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_llm_one_default ON public.llm_profiles USING btree (is_default) WHERE is_default;


--
-- Name: uq_llm_owner_name; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_llm_owner_name ON public.llm_profiles USING btree (COALESCE(user_id, (0)::bigint), name);


--
-- Name: uq_llm_owner_one_default; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_llm_owner_one_default ON public.llm_profiles USING btree (COALESCE(user_id, (0)::bigint)) WHERE is_default;


--
-- Name: uq_operation_jobs_active; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_operation_jobs_active ON public.operation_jobs USING btree (task_id, kind, dedup_key) WHERE ((status = ANY (ARRAY['queued'::text, 'running'::text])) AND (dedup_key <> ''::text));


--
-- Name: uq_remediation_retests_active; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_remediation_retests_active ON public.remediation_retests USING btree (finding_id, dedupe_key) WHERE (state = ANY (ARRAY['scheduled'::text, 'ready'::text, 'running'::text, 'awaiting_approval'::text]));


--
-- Name: uq_sv2_value; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_sv2_value ON public.company_scope USING btree (company_id, kind, value) WHERE (kind = ANY (ARRAY['icp'::text, 'keyword'::text]));


--
-- Name: uq_target_pins_active; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_target_pins_active ON public.target_pins USING btree (COALESCE(task_id, (0)::bigint), COALESCE(conversation_id, (0)::bigint), host, port) WHERE (status = 'active'::text);


--
-- Name: uq_task_scope_v2; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_task_scope_v2 ON public.task_scope USING btree (task_id, kind, COALESCE(domain, ''::text), COALESCE((net)::text, ''::text), COALESCE(company_id, (0)::bigint), COALESCE(value, ''::text));


--
-- Name: uq_tool_runs_active; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_tool_runs_active ON public.tool_runs USING btree (COALESCE(task_id, (0)::bigint), tool_id, operation, dedup_key) WHERE ((status = ANY (ARRAY['queued'::text, 'running'::text])) AND (dedup_key <> ''::text));


--
-- Name: uq_users_email_lower; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_users_email_lower ON public.users USING btree (lower(email)) WHERE (email <> ''::text);


--
-- Name: uq_users_username_lower; Type: INDEX; Schema: public; Owner: artex
--

CREATE UNIQUE INDEX uq_users_username_lower ON public.users USING btree (lower(username));


--
-- Name: agent_triggers trg_agent_triggers_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_agent_triggers_upd BEFORE UPDATE ON public.agent_triggers FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: agents trg_agents_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_agents_upd BEFORE UPDATE ON public.agents FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: asset_intercept_rules trg_asset_intercept_rules_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_asset_intercept_rules_upd BEFORE UPDATE ON public.asset_intercept_rules FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: assets trg_assets_task_links; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_assets_task_links AFTER INSERT OR UPDATE OF task_ids ON public.assets FOR EACH ROW EXECUTE FUNCTION public.sync_task_asset_links();


--
-- Name: assets trg_av2_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_av2_upd BEFORE UPDATE ON public.assets FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: companies trg_companies_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_companies_upd BEFORE UPDATE ON public.companies FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: conversations trg_conversation_retest_delete; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_conversation_retest_delete BEFORE DELETE ON public.conversations FOR EACH ROW EXECUTE FUNCTION public.stop_deleted_conversation_retest();


--
-- Name: conversations trg_conversations_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_conversations_upd BEFORE UPDATE ON public.conversations FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: explorations trg_exp_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_exp_upd BEFORE UPDATE ON public.explorations FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: exploration_nodes trg_expnodes_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_expnodes_upd BEFORE UPDATE ON public.exploration_nodes FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: intercept_rules trg_intercept_rules_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_intercept_rules_upd BEFORE UPDATE ON public.intercept_rules FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: llm_profiles trg_llm_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_llm_upd BEFORE UPDATE ON public.llm_profiles FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: mcp_servers trg_mcp_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_mcp_upd BEFORE UPDATE ON public.mcp_servers FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: notification_channels trg_notification_channels_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_notification_channels_upd BEFORE UPDATE ON public.notification_channels FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: task_archives trg_task_archives_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_task_archives_upd BEFORE UPDATE ON public.task_archives FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: task_asset_links trg_task_asset_links_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_task_asset_links_upd BEFORE UPDATE ON public.task_asset_links FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: task_categories trg_task_categories_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_task_categories_upd BEFORE UPDATE ON public.task_categories FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: task_intercept_rules trg_task_intercept_rules_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_task_intercept_rules_upd BEFORE UPDATE ON public.task_intercept_rules FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: task_llm_profiles trg_task_llm_profiles_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_task_llm_profiles_upd BEFORE UPDATE ON public.task_llm_profiles FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: task_templates trg_task_templates_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_task_templates_upd BEFORE UPDATE ON public.task_templates FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: tasks trg_tasks_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_tasks_upd BEFORE UPDATE ON public.tasks FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: tools trg_tools_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_tools_upd BEFORE UPDATE ON public.tools FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: traffic_rewrite_rules trg_traffic_rewrite_rules_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_traffic_rewrite_rules_upd BEFORE UPDATE ON public.traffic_rewrite_rules FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: users trg_users_upd; Type: TRIGGER; Schema: public; Owner: artex
--

CREATE TRIGGER trg_users_upd BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: activity activity_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.activity
    ADD CONSTRAINT activity_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE CASCADE;


--
-- Name: activity activity_node_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.activity
    ADD CONSTRAINT activity_node_id_fkey FOREIGN KEY (node_id) REFERENCES public.exploration_nodes(id) ON DELETE SET NULL;


--
-- Name: agent_prompt_vars agent_prompt_vars_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompt_vars
    ADD CONSTRAINT agent_prompt_vars_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;


--
-- Name: agent_prompts agent_prompts_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_prompts
    ADD CONSTRAINT agent_prompts_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;


--
-- Name: agent_skill_visibility agent_skill_visibility_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_skill_visibility
    ADD CONSTRAINT agent_skill_visibility_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;


--
-- Name: agent_visibility agent_visibility_agent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agent_visibility
    ADD CONSTRAINT agent_visibility_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;


--
-- Name: agents agents_llm_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_llm_profile_id_fkey FOREIGN KEY (llm_profile_id) REFERENCES public.llm_profiles(id) ON DELETE SET NULL;


--
-- Name: assets assets_company_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_company_id_fkey FOREIGN KEY (company_id) REFERENCES public.companies(id) ON DELETE SET NULL;


--
-- Name: attack_path_events attack_path_events_path_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_path_events
    ADD CONSTRAINT attack_path_events_path_id_fkey FOREIGN KEY (path_id) REFERENCES public.attack_paths(id) ON DELETE CASCADE;


--
-- Name: attack_path_events attack_path_events_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_path_events
    ADD CONSTRAINT attack_path_events_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: attack_paths attack_paths_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.attack_paths
    ADD CONSTRAINT attack_paths_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: browser_events browser_events_session_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.browser_events
    ADD CONSTRAINT browser_events_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.browser_sessions(id) ON DELETE CASCADE;


--
-- Name: browser_sessions browser_sessions_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: browser_sessions browser_sessions_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: companies companies_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.companies
    ADD CONSTRAINT companies_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: company_scope company_scope_company_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.company_scope
    ADD CONSTRAINT company_scope_company_id_fkey FOREIGN KEY (company_id) REFERENCES public.companies(id) ON DELETE CASCADE;


--
-- Name: conversation_activities conversation_activities_conversation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.conversation_activities
    ADD CONSTRAINT conversation_activities_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES public.conversations(id) ON DELETE CASCADE;


--
-- Name: conversations conversations_llm_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.conversations
    ADD CONSTRAINT conversations_llm_profile_id_fkey FOREIGN KEY (llm_profile_id) REFERENCES public.llm_profiles(id) ON DELETE SET NULL;


--
-- Name: conversations conversations_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.conversations
    ADD CONSTRAINT conversations_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: coverage_ledger_history coverage_ledger_history_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.coverage_ledger_history
    ADD CONSTRAINT coverage_ledger_history_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: coverage_ledger coverage_ledger_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.coverage_ledger
    ADD CONSTRAINT coverage_ledger_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: detection_queries detection_queries_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_queries
    ADD CONSTRAINT detection_queries_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES public.detection_connectors(id) ON DELETE SET NULL;


--
-- Name: detection_queries detection_queries_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_queries
    ADD CONSTRAINT detection_queries_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: detection_runs detection_runs_activity_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_runs
    ADD CONSTRAINT detection_runs_activity_run_id_fkey FOREIGN KEY (activity_run_id) REFERENCES public.tool_runs(id) ON DELETE SET NULL;


--
-- Name: detection_runs detection_runs_connector_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_runs
    ADD CONSTRAINT detection_runs_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES public.detection_connectors(id) ON DELETE SET NULL;


--
-- Name: detection_runs detection_runs_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.detection_runs
    ADD CONSTRAINT detection_runs_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: diff_runs diff_runs_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.diff_runs
    ADD CONSTRAINT diff_runs_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE CASCADE;


--
-- Name: diff_runs diff_runs_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.diff_runs
    ADD CONSTRAINT diff_runs_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE SET NULL;


--
-- Name: execution_campaigns execution_campaigns_current_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_campaigns
    ADD CONSTRAINT execution_campaigns_current_run_id_fkey FOREIGN KEY (current_run_id) REFERENCES public.tool_runs(id) ON DELETE SET NULL;


--
-- Name: execution_campaigns execution_campaigns_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_campaigns
    ADD CONSTRAINT execution_campaigns_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: execution_checkpoints execution_checkpoints_campaign_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_checkpoints
    ADD CONSTRAINT execution_checkpoints_campaign_id_fkey FOREIGN KEY (campaign_id) REFERENCES public.execution_campaigns(id) ON DELETE CASCADE;


--
-- Name: execution_checkpoints execution_checkpoints_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_checkpoints
    ADD CONSTRAINT execution_checkpoints_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: execution_events execution_events_campaign_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_events
    ADD CONSTRAINT execution_events_campaign_id_fkey FOREIGN KEY (campaign_id) REFERENCES public.execution_campaigns(id) ON DELETE CASCADE;


--
-- Name: execution_events execution_events_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_events
    ADD CONSTRAINT execution_events_run_id_fkey FOREIGN KEY (run_id) REFERENCES public.tool_runs(id) ON DELETE SET NULL;


--
-- Name: execution_events execution_events_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.execution_events
    ADD CONSTRAINT execution_events_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: exploration_anchors exploration_anchors_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: exploration_anchors exploration_anchors_node_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_node_id_fkey FOREIGN KEY (node_id) REFERENCES public.exploration_nodes(id) ON DELETE CASCADE;


--
-- Name: exploration_edges exploration_edges_dst_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_dst_id_fkey FOREIGN KEY (dst_id) REFERENCES public.exploration_nodes(id) ON DELETE CASCADE;


--
-- Name: exploration_edges exploration_edges_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE CASCADE;


--
-- Name: exploration_edges exploration_edges_src_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_src_id_fkey FOREIGN KEY (src_id) REFERENCES public.exploration_nodes(id) ON DELETE CASCADE;


--
-- Name: exploration_nodes exploration_nodes_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.exploration_nodes
    ADD CONSTRAINT exploration_nodes_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE CASCADE;


--
-- Name: finding_retests finding_retests_conversation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_retests
    ADD CONSTRAINT finding_retests_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES public.conversations(id) ON DELETE SET NULL;


--
-- Name: finding_retests finding_retests_finding_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_retests
    ADD CONSTRAINT finding_retests_finding_id_fkey FOREIGN KEY (finding_id) REFERENCES public.findings(id) ON DELETE CASCADE;


--
-- Name: finding_traffic_bindings finding_traffic_bindings_finding_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_traffic_bindings
    ADD CONSTRAINT finding_traffic_bindings_finding_id_fkey FOREIGN KEY (finding_id) REFERENCES public.findings(id) ON DELETE CASCADE;


--
-- Name: finding_traffic_bindings finding_traffic_bindings_snapshot_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_traffic_bindings
    ADD CONSTRAINT finding_traffic_bindings_snapshot_id_fkey FOREIGN KEY (snapshot_id) REFERENCES public.traffic_evidence_snapshots(id);


--
-- Name: finding_verifications finding_verifications_finding_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_verifications
    ADD CONSTRAINT finding_verifications_finding_id_fkey FOREIGN KEY (finding_id) REFERENCES public.findings(id) ON DELETE CASCADE;


--
-- Name: finding_verifications finding_verifications_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.finding_verifications
    ADD CONSTRAINT finding_verifications_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE SET NULL;


--
-- Name: findings findings_node_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_node_id_fkey FOREIGN KEY (node_id) REFERENCES public.exploration_nodes(id) ON DELETE SET NULL;


--
-- Name: findings findings_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE SET NULL;


--
-- Name: agents fk_agents_curprompt; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT fk_agents_curprompt FOREIGN KEY (current_prompt_id) REFERENCES public.agent_prompts(id) ON DELETE SET NULL;


--
-- Name: graph_entities graph_entities_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_entities
    ADD CONSTRAINT graph_entities_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE SET NULL;


--
-- Name: graph_entities graph_entities_finding_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_entities
    ADD CONSTRAINT graph_entities_finding_id_fkey FOREIGN KEY (finding_id) REFERENCES public.findings(id) ON DELETE SET NULL;


--
-- Name: graph_entities graph_entities_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_entities
    ADD CONSTRAINT graph_entities_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: graph_events graph_events_entity_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_events
    ADD CONSTRAINT graph_events_entity_id_fkey FOREIGN KEY (entity_id) REFERENCES public.graph_entities(id) ON DELETE SET NULL;


--
-- Name: graph_events graph_events_relationship_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_events
    ADD CONSTRAINT graph_events_relationship_id_fkey FOREIGN KEY (relationship_id) REFERENCES public.graph_relationships(id) ON DELETE SET NULL;


--
-- Name: graph_events graph_events_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_events
    ADD CONSTRAINT graph_events_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: graph_relationships graph_relationships_dst_entity_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_relationships
    ADD CONSTRAINT graph_relationships_dst_entity_id_fkey FOREIGN KEY (dst_entity_id) REFERENCES public.graph_entities(id) ON DELETE CASCADE;


--
-- Name: graph_relationships graph_relationships_src_entity_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_relationships
    ADD CONSTRAINT graph_relationships_src_entity_id_fkey FOREIGN KEY (src_entity_id) REFERENCES public.graph_entities(id) ON DELETE CASCADE;


--
-- Name: graph_relationships graph_relationships_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.graph_relationships
    ADD CONSTRAINT graph_relationships_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: http_sequences http_sequences_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.http_sequences
    ADD CONSTRAINT http_sequences_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: intel_snapshots intel_snapshots_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intel_snapshots
    ADD CONSTRAINT intel_snapshots_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: intercept_pending intercept_pending_conversation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intercept_pending
    ADD CONSTRAINT intercept_pending_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES public.conversations(id) ON DELETE CASCADE;


--
-- Name: intercept_pending intercept_pending_rule_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.intercept_pending
    ADD CONSTRAINT intercept_pending_rule_id_fkey FOREIGN KEY (rule_id) REFERENCES public.intercept_rules(id) ON DELETE SET NULL;


--
-- Name: llm_profile_health llm_profile_health_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_profile_health
    ADD CONSTRAINT llm_profile_health_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES public.llm_profiles(id) ON DELETE CASCADE;


--
-- Name: llm_profiles llm_profiles_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.llm_profiles
    ADD CONSTRAINT llm_profiles_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: main_sessions main_sessions_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.main_sessions
    ADD CONSTRAINT main_sessions_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE CASCADE;


--
-- Name: mcp_tools_cache mcp_tools_cache_server_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.mcp_tools_cache
    ADD CONSTRAINT mcp_tools_cache_server_id_fkey FOREIGN KEY (server_id) REFERENCES public.mcp_servers(id) ON DELETE CASCADE;


--
-- Name: notification_deliveries notification_deliveries_channel_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_deliveries
    ADD CONSTRAINT notification_deliveries_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES public.notification_channels(id) ON DELETE CASCADE;


--
-- Name: notification_deliveries notification_deliveries_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.notification_deliveries
    ADD CONSTRAINT notification_deliveries_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.notification_events(id) ON DELETE CASCADE;


--
-- Name: oob_interactions oob_interactions_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.oob_interactions
    ADD CONSTRAINT oob_interactions_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE SET NULL;


--
-- Name: operation_jobs operation_jobs_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.operation_jobs
    ADD CONSTRAINT operation_jobs_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: password_resets password_resets_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.password_resets
    ADD CONSTRAINT password_resets_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: payload_library payload_library_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.payload_library
    ADD CONSTRAINT payload_library_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE SET NULL;


--
-- Name: remediation_events remediation_events_record_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_events
    ADD CONSTRAINT remediation_events_record_id_fkey FOREIGN KEY (record_id) REFERENCES public.remediation_records(id) ON DELETE CASCADE;


--
-- Name: remediation_events remediation_events_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_events
    ADD CONSTRAINT remediation_events_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: remediation_records remediation_records_finding_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_records
    ADD CONSTRAINT remediation_records_finding_id_fkey FOREIGN KEY (finding_id) REFERENCES public.findings(id) ON DELETE CASCADE;


--
-- Name: remediation_records remediation_records_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_records
    ADD CONSTRAINT remediation_records_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: remediation_retests remediation_retests_finding_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_retests
    ADD CONSTRAINT remediation_retests_finding_id_fkey FOREIGN KEY (finding_id) REFERENCES public.findings(id) ON DELETE CASCADE;


--
-- Name: remediation_retests remediation_retests_last_verification_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_retests
    ADD CONSTRAINT remediation_retests_last_verification_id_fkey FOREIGN KEY (last_verification_id) REFERENCES public.finding_verifications(id) ON DELETE SET NULL;


--
-- Name: remediation_retests remediation_retests_record_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_retests
    ADD CONSTRAINT remediation_retests_record_id_fkey FOREIGN KEY (record_id) REFERENCES public.remediation_records(id) ON DELETE SET NULL;


--
-- Name: remediation_retests remediation_retests_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_retests
    ADD CONSTRAINT remediation_retests_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: remediation_verifications remediation_verifications_after_verification_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_verifications
    ADD CONSTRAINT remediation_verifications_after_verification_id_fkey FOREIGN KEY (after_verification_id) REFERENCES public.finding_verifications(id) ON DELETE SET NULL;


--
-- Name: remediation_verifications remediation_verifications_before_verification_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_verifications
    ADD CONSTRAINT remediation_verifications_before_verification_id_fkey FOREIGN KEY (before_verification_id) REFERENCES public.finding_verifications(id) ON DELETE SET NULL;


--
-- Name: remediation_verifications remediation_verifications_record_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_verifications
    ADD CONSTRAINT remediation_verifications_record_id_fkey FOREIGN KEY (record_id) REFERENCES public.remediation_records(id) ON DELETE CASCADE;


--
-- Name: remediation_verifications remediation_verifications_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.remediation_verifications
    ADD CONSTRAINT remediation_verifications_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: rsi_lesson_evidence rsi_lesson_evidence_lesson_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lesson_evidence
    ADD CONSTRAINT rsi_lesson_evidence_lesson_id_fkey FOREIGN KEY (lesson_id) REFERENCES public.rsi_lessons(id) ON DELETE CASCADE;


--
-- Name: rsi_lesson_usage rsi_lesson_usage_lesson_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lesson_usage
    ADD CONSTRAINT rsi_lesson_usage_lesson_id_fkey FOREIGN KEY (lesson_id) REFERENCES public.rsi_lessons(id) ON DELETE CASCADE;


--
-- Name: rsi_lesson_usage rsi_lesson_usage_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lesson_usage
    ADD CONSTRAINT rsi_lesson_usage_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: rsi_lessons rsi_lessons_category_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lessons
    ADD CONSTRAINT rsi_lessons_category_id_fkey FOREIGN KEY (category_id) REFERENCES public.task_categories(id) ON DELETE SET NULL;


--
-- Name: rsi_lessons rsi_lessons_company_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.rsi_lessons
    ADD CONSTRAINT rsi_lessons_company_id_fkey FOREIGN KEY (company_id) REFERENCES public.companies(id) ON DELETE SET NULL;


--
-- Name: side_question_requests side_question_requests_session_key_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_requests
    ADD CONSTRAINT side_question_requests_session_key_fkey FOREIGN KEY (session_key) REFERENCES public.side_question_sessions(session_key) ON DELETE CASCADE;


--
-- Name: side_question_sessions side_question_sessions_conversation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_sessions
    ADD CONSTRAINT side_question_sessions_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES public.conversations(id) ON DELETE CASCADE;


--
-- Name: side_question_sessions side_question_sessions_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_sessions
    ADD CONSTRAINT side_question_sessions_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE CASCADE;


--
-- Name: side_question_sessions side_question_sessions_intent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_sessions
    ADD CONSTRAINT side_question_sessions_intent_id_fkey FOREIGN KEY (intent_id) REFERENCES public.exploration_nodes(id) ON DELETE CASCADE;


--
-- Name: side_question_sessions side_question_sessions_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.side_question_sessions
    ADD CONSTRAINT side_question_sessions_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: strategy_decisions strategy_decisions_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.strategy_decisions
    ADD CONSTRAINT strategy_decisions_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: strategy_versions strategy_versions_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.strategy_versions
    ADD CONSTRAINT strategy_versions_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_archives task_archives_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_archives
    ADD CONSTRAINT task_archives_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: task_archives task_archives_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_archives
    ADD CONSTRAINT task_archives_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_asset_links task_asset_links_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_asset_links
    ADD CONSTRAINT task_asset_links_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: task_asset_links task_asset_links_source_node_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_asset_links
    ADD CONSTRAINT task_asset_links_source_node_id_fkey FOREIGN KEY (source_node_id) REFERENCES public.exploration_nodes(id) ON DELETE SET NULL;


--
-- Name: task_asset_links task_asset_links_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_asset_links
    ADD CONSTRAINT task_asset_links_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_constraints task_constraints_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_constraints
    ADD CONSTRAINT task_constraints_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE CASCADE;


--
-- Name: task_credentials task_credentials_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_credentials
    ADD CONSTRAINT task_credentials_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_intercept_rules task_intercept_rules_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_intercept_rules
    ADD CONSTRAINT task_intercept_rules_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_llm_profiles task_llm_profiles_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_llm_profiles
    ADD CONSTRAINT task_llm_profiles_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES public.llm_profiles(id) ON DELETE CASCADE;


--
-- Name: task_llm_profiles task_llm_profiles_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_llm_profiles
    ADD CONSTRAINT task_llm_profiles_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_relations task_relations_source_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_relations
    ADD CONSTRAINT task_relations_source_task_id_fkey FOREIGN KEY (source_task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_relations task_relations_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_relations
    ADD CONSTRAINT task_relations_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_scope task_scope_company_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_scope
    ADD CONSTRAINT task_scope_company_id_fkey FOREIGN KEY (company_id) REFERENCES public.companies(id) ON DELETE CASCADE;


--
-- Name: task_scope task_scope_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_scope
    ADD CONSTRAINT task_scope_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: task_templates task_templates_category_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.task_templates
    ADD CONSTRAINT task_templates_category_id_fkey FOREIGN KEY (category_id) REFERENCES public.task_categories(id) ON DELETE SET NULL;


--
-- Name: tasks tasks_active_llm_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_active_llm_profile_id_fkey FOREIGN KEY (active_llm_profile_id) REFERENCES public.llm_profiles(id) ON DELETE SET NULL;


--
-- Name: tasks tasks_category_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_category_id_fkey FOREIGN KEY (category_id) REFERENCES public.task_categories(id) ON DELETE SET NULL;


--
-- Name: tasks tasks_company_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_company_id_fkey FOREIGN KEY (company_id) REFERENCES public.companies(id) ON DELETE SET NULL;


--
-- Name: tasks tasks_exploration_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_exploration_id_fkey FOREIGN KEY (exploration_id) REFERENCES public.explorations(id) ON DELETE RESTRICT;


--
-- Name: tasks tasks_llm_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_llm_profile_id_fkey FOREIGN KEY (llm_profile_id) REFERENCES public.llm_profiles(id) ON DELETE SET NULL;


--
-- Name: tasks tasks_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tasks
    ADD CONSTRAINT tasks_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: tool_runs tool_runs_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.tool_runs
    ADD CONSTRAINT tool_runs_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.tasks(id) ON DELETE CASCADE;


--
-- Name: users users_active_llm_profile_fk; Type: FK CONSTRAINT; Schema: public; Owner: artex
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_active_llm_profile_fk FOREIGN KEY (active_llm_profile_id) REFERENCES public.llm_profiles(id) ON DELETE SET NULL;


--
-- PostgreSQL database dump complete
--

\unrestrict 4dLgt1TMQ1yQJozaGrTUwGBd6NtXao8lMfzbqhulnEtZ8jQab2oyY4DDpVbqoIu

