package web

// machineRoutes are the inventory, the steps of "Add a machine" and the page
// about machines that cannot be read. Services: Machines, HostKeys,
// Credentials.
func (s *Server) machineRoutes() []Route {
	return []Route{
		{Method: get, Pattern: "/machines", Access: viewer, Handler: s.machines, Page: "machines"},
		{Method: get, Pattern: "/machines/new", Access: operator, Handler: s.machineNew, Page: "machine-new"},
		{Method: post, Pattern: "/machines", Access: operator, Handler: s.createMachine, Page: "machine-new", Form: MachineForm{}},
		{Method: get, Pattern: "/machines/import/template", Access: operator, Handler: s.importTemplate}, // an empty list
		{Method: get, Pattern: "/machines/import", Access: operator, Handler: s.importPage, Page: "machines-import"},
		{Method: post, Pattern: "/machines/import", Access: operator, MaxBody: ImportMaxBody, Handler: s.importMachines, Page: "machines-import", Form: ImportForm{}},
		{Method: post, Pattern: "/machines/selection", Access: operator, Handler: s.selectMachines, Page: "machines-confirm", Form: MachinesForm{}}, // says what a bulk action will do, changes nothing
		{Method: post, Pattern: "/machines/change", Access: operator, Handler: s.changeMachines, Page: "machines-confirm", Form: MachinesForm{}},
		{Method: get, Pattern: "/machines/{id}", Access: viewer, Handler: s.machine, Page: "machine"},
		{Method: get, Pattern: "/machines/{id}/access", Access: viewer, Handler: s.machineAccess, Page: "machine-access"},
		{Method: get, Pattern: "/machines/{id}/scans", Access: viewer, Handler: s.machineScans, Page: "machine-scans"},
		{Method: get, Pattern: "/machines/{id}/setup", Access: operator, Handler: s.machineSetup, Page: "machine-setup"}, // the steps of "Add a machine"
		{Method: post, Pattern: "/machines/{id}/key", Access: operator, Handler: s.chooseKey, Page: "machine-setup", Form: ChooseKeyForm{}},
		{Method: get, Pattern: "/machines/{id}/delete", Access: operator, Handler: s.machineRemove, Page: "machines-confirm"}, // what a removal does, changes nothing
		{Method: get, Pattern: "/machines/{id}/edit", Access: operator, Handler: s.machineSettings, Page: "machine-settings"},
		{Method: post, Pattern: "/machines/{id}", Access: operator, Handler: s.changeMachine, Page: "machine-settings", Form: MachineSettingsForm{}},
		{Method: post, Pattern: "/machines/{id}/delete", Access: operator, Handler: s.deleteMachine, Page: "machines-confirm", Form: RemoveForm{}},
		{Method: post, Pattern: "/machines/{id}/check", Access: operator, Handler: s.checkMachine, Form: CheckForm{}},

		{Method: get, Pattern: "/access", Access: viewer, Handler: s.access, Page: "access"},
		{Method: post, Pattern: "/access/check", Access: operator, Handler: s.checkAccess, Form: Selection{}}, // repeats the access check of many machines
		{Method: post, Pattern: "/access/acknowledge", Access: operator, Handler: s.acknowledgeAccess, Form: Selection{}},

		// Host keys. Approving a first key and approving a changed one are
		// two routes, because they need different roles.
		{Method: get, Pattern: "/host-keys/{id}", Access: viewer, Handler: s.hostKey, Page: "host-key"},
		{Method: get, Pattern: "/host-keys", Access: viewer, Handler: s.hostKeys, Page: "host-keys"},
		{Method: post, Pattern: "/host-keys/approve", Access: operator, Handler: s.approveHostKeys, Page: "host-keys-confirm", Form: ApproveForm{}}, // several first keys at once
		// A pasted fingerprint or list is compared with one key, or with all
		// that wait.
		{Method: post, Pattern: "/host-keys/compare", Access: operator, Handler: s.compareHostKeys, Page: "host-keys", Form: CompareForm{}},
		{Method: post, Pattern: "/host-keys/{id}/compare", Access: operator, Handler: s.compareHostKey, Page: "host-key", Form: CompareForm{}},
		{Method: post, Pattern: "/machines/{id}/host-key/fetch", Access: operator, Handler: s.fetchHostKey, Page: "machine-setup", Form: NextForm{}},
		{Method: post, Pattern: "/host-keys/{id}/approve", Access: operator, Handler: s.approveHostKey, Page: "host-keys-confirm", Form: ApproveOneForm{}},
		{Method: post, Pattern: "/host-keys/{id}/approve-changed", Access: admin, Proof: true, Handler: s.approveChangedKey, Page: "host-key", Form: ChangedKeyForm{}},
		{Method: post, Pattern: "/host-keys/{id}/reject", Access: operator, Handler: s.rejectHostKey, Form: NextForm{}},
	}
}
