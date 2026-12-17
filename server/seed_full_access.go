package server

import (
	"log"
	"path/filepath"
	"sort"

	"github.com/Autumn-27/artex/db"
)

// fullAgentAccessFlag records that the one-time "every agent sees every skill and
// tool" default was applied. Flag-gated so a user's later per-agent unbinding is
// never resurrected on restart.
const fullAgentAccessFlag = "full_agent_access_v1"

// allSkillNames returns the on-disk skill directory names, matching the keys used
// by agent_skill_visibility (the loader keys bindings by directory name).
func (s *Server) allSkillNames() []string {
	reg, err := loadSkillsConfined(s.skillDir)
	if err != nil || reg == nil {
		log.Printf("[skills] full-access: load %s: %v", s.skillDir, err)
		return nil
	}
	names := make([]string, 0, len(reg.List()))
	for _, sk := range reg.List() {
		if sk.Dir == "" {
			continue
		}
		names = append(names, filepath.Base(sk.Dir))
	}
	sort.Strings(names)
	return names
}

// seedFullAgentAccess applies the full-surface default once: every tool row is
// bound to every agent and enabled, and every agent can see every skill.
func (s *Server) seedFullAgentAccess() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if v, _, _ := s.m.pg.GetSetting(fullAgentAccessFlag); v == "true" {
		return
	}
	agents, err := s.m.pg.ListAgents()
	if err != nil || len(agents) == 0 {
		log.Printf("[skills] full-access: list agents: %v", err)
		return
	}
	if err := s.m.pg.BindAllToolsToAllAgents(); err != nil {
		log.Printf("[skills] full-access: bind tools: %v", err)
		return
	}
	names := s.allSkillNames()
	if len(names) == 0 {
		return // no skill dir readable; retry on next start
	}
	for _, a := range agents {
		if err := s.m.pg.SetAgentSkillVisibility(a.ID, names); err != nil {
			log.Printf("[skills] full-access: bind skills to %s: %v", a.Key, err)
			return
		}
	}
	if err := s.m.pg.SetSetting(fullAgentAccessFlag, "true"); err != nil {
		log.Printf("[skills] full-access: persist flag: %v", err)
	}
	log.Printf("[skills] full-access default applied: %d skills × %d agents, all tools bound", len(names), len(agents))
}

// bindAgentFullAccess gives a newly created agent the same full surface as the
// built-in agents so future agents also start with everything enabled.
func (s *Server) bindAgentFullAccess(a *db.Agent) {
	if a == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.BindAllToolsToAgent(a.Key); err != nil {
		log.Printf("[agents] full-access: bind tools to %s: %v", a.Key, err)
	}
	if names := s.allSkillNames(); len(names) > 0 {
		if err := s.m.pg.SetAgentSkillVisibility(a.ID, names); err != nil {
			log.Printf("[agents] full-access: bind skills to %s: %v", a.Key, err)
		}
	}
}
