package session

import (
	"iter"
	"maps"
	"slices"

	"github.com/pkg/errors"
	bolt "go.etcd.io/bbolt"

	attackTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack"
	kindTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack/kind"
	capecTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/capec"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/cwe"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/boltdb"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/cache"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
)

type Storage interface {
	Open() error
	Close() error

	GetMetadata() (*dbTypes.Metadata, error)
	PutMetadata(dbTypes.Metadata) error

	Put(string) error
	GetRoot(dataTypes.RootID) (dbTypes.VulnerabilityData, error)
	GetAdvisory(advisoryContentTypes.AdvisoryID, ...sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory, error)
	GetVulnerability(vulnerabilityContentTypes.VulnerabilityID, ...sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability, error)
	GetEcosystems() ([]ecosystemTypes.Ecosystem, error)
	GetIndex(ecosystemTypes.Ecosystem, string) ([]dataTypes.RootID, error)
	GetDetection(ecosystemTypes.Ecosystem, dataTypes.RootID) (map[sourceTypes.SourceID][]conditionTypes.Condition, error)
	GetMicrosoftKB(string) (map[sourceTypes.SourceID]microsoftkbTypes.KB, error)
	GetAttack(kindTypes.Kind, string) (map[sourceTypes.SourceID]attackTypes.Attack, error)
	GetCAPEC(string) (map[sourceTypes.SourceID]capecTypes.CAPEC, error)
	GetCWE(string) (map[sourceTypes.SourceID]cweTypes.CWE, error)
	GetDataSources() ([]datasourceTypes.DataSource, error)
	GetDataSource(sourceTypes.SourceID) (datasourceTypes.DataSource, error)

	DeleteAll() error
	Initialize() error
}

type Config struct {
	Type      string
	Path      string
	Debug     bool
	Options   StorageOptions
	WithCache bool
}

type StorageOptions struct {
	BoltDB *bolt.Options
}

type Session struct {
	storage Storage
	cache   *cache.Cache
}

func (c Config) New() (*Session, error) {
	s, err := func() (Storage, error) {
		switch c.Type {
		case "boltdb":
			return &boltdb.Connection{Config: &boltdb.Config{Path: c.Path, Options: c.Options.BoltDB}}, nil
		default:
			return nil, errors.Errorf("%s is not support dbtype", c.Type)
		}
	}()
	if err != nil {
		return nil, errors.Wrap(err, "new db connection")
	}
	sesh := &Session{
		storage: s,
		cache: func() *cache.Cache {
			if c.WithCache {
				return cache.New()
			}
			return nil
		}(),
	}
	return sesh, nil
}

func (s Session) Storage() Storage {
	return s.storage
}

func (s Session) Cache() *cache.Cache {
	return s.cache
}

func SchemaVersion(t string) (uint, error) {
	switch t {
	case "boltdb":
		return boltdb.SchemaVersion, nil
	default:
		return 0, errors.Errorf("%s is not support dbtype", t)
	}
}

func (s Session) GetVulnerabilityData(id dataTypes.RootID, filter dbTypes.Filter) (dbTypes.VulnerabilityData, error) {
	root := dbTypes.VulnerabilityData{ID: string(id)}

	if filter.ExcludesRootID(id) {
		return root, nil
	}

	r, err := s.Storage().GetRoot(id)
	if err != nil {
		return dbTypes.VulnerabilityData{}, errors.Wrap(err, "get root")
	}

	r = filter.ApplyShallowly(r)

	for _, a := range r.Advisories {
		m, err := s.getAdvisory(a.ID, filter.DataSources)
		if err != nil {
			return dbTypes.VulnerabilityData{}, errors.Wrap(err, "get advisory")
		}

		m = filter.ApplyToAdvisories(m)
		if len(m) == 0 {
			continue
		}

		root.Advisories = append(root.Advisories, dbTypes.VulnerabilityDataAdvisory{
			ID:       a.ID,
			Contents: m,
		})
	}

	for _, v := range r.Vulnerabilities {
		m, err := s.getVulnerability(v.ID, filter.DataSources)
		if err != nil {
			return dbTypes.VulnerabilityData{}, errors.Wrap(err, "get vulnerability")
		}

		m = filter.ApplyToVulnerabilities(m)
		if len(m) == 0 {
			continue
		}

		root.Vulnerabilities = append(root.Vulnerabilities, dbTypes.VulnerabilityDataVulnerability{
			ID:       v.ID,
			Contents: m,
		})
	}

	for _, d := range r.Detections {
		if filter.ExcludesEcosystem(d.Ecosystem) {
			continue
		}

		m, err := s.Storage().GetDetection(d.Ecosystem, id)
		if err != nil {
			return dbTypes.VulnerabilityData{}, errors.Wrap(err, "get detection")
		}

		m = filter.ApplyToDetections(m)
		if len(m) == 0 {
			continue
		}

		root.Detections = append(root.Detections, dbTypes.VulnerabilityDataDetection{
			Ecosystem: d.Ecosystem,
			Contents:  map[dataTypes.RootID]map[sourceTypes.SourceID][]conditionTypes.Condition{id: m},
		})
	}

	for _, datasource := range r.DataSources {
		if filter.ExcludesDataSource(datasource.ID) {
			continue
		}

		ds, err := s.Storage().GetDataSource(datasource.ID)
		if err != nil {
			return dbTypes.VulnerabilityData{}, errors.Wrap(err, "get datasource")
		}

		root.DataSources = append(root.DataSources, ds)
	}

	return root, nil
}

func (s Session) GetVulnerabilityDataByAdvisoryID(id advisoryContentTypes.AdvisoryID, filter dbTypes.Filter) (dbTypes.VulnerabilityData, error) {
	root := dbTypes.VulnerabilityData{ID: string(id)}

	am, err := s.getAdvisory(id, filter.DataSources)
	if err != nil {
		return dbTypes.VulnerabilityData{}, errors.Wrap(err, "get advisory")
	}

	am = filter.ApplyToAdvisories(am)
	if len(am) == 0 {
		return root, nil
	}

	if slices.Contains(filter.Contents, dbTypes.FilterContentTypeAdvisories) {
		root.Advisories = []dbTypes.VulnerabilityDataAdvisory{
			{
				ID:       id,
				Contents: am,
			},
		}
	}

	for rootID := range func() iter.Seq[dataTypes.RootID] {
		return func(yield func(dataTypes.RootID) bool) {
			// Sources may name the same root; each root is visited once, as
			// fetching it again adds nothing to what is merged below.
			seen := make(map[dataTypes.RootID]struct{})
			for _, m := range am {
				for rootID := range m {
					if _, ok := seen[rootID]; ok {
						continue
					}
					seen[rootID] = struct{}{}
					if !yield(rootID) {
						return
					}
				}
			}
		}
	}() {
		d, err := s.GetVulnerabilityData(rootID, dbTypes.Filter{
			Contents:    slices.DeleteFunc(slices.Clone(filter.Contents), func(e dbTypes.FilterContentType) bool { return e == dbTypes.FilterContentTypeAdvisories }),
			DataSources: filter.DataSources,
			Ecosystems:  filter.Ecosystems,
			RootIDs:     filter.RootIDs,
		})
		if err != nil {
			return dbTypes.VulnerabilityData{}, errors.Wrapf(err, "get vulnerability data by root id: %s", rootID)
		}

		for _, v := range d.Vulnerabilities {
			if !slices.ContainsFunc(root.Vulnerabilities, func(e dbTypes.VulnerabilityDataVulnerability) bool {
				return e.ID == v.ID
			}) {
				root.Vulnerabilities = append(root.Vulnerabilities, v)
			}
		}

		for _, dd := range d.Detections {
			switch i := slices.IndexFunc(root.Detections, func(e dbTypes.VulnerabilityDataDetection) bool { return e.Ecosystem == dd.Ecosystem }); i {
			case -1:
				root.Detections = append(root.Detections, dd)
			default:
				rd := root.Detections[i]
				maps.Copy(rd.Contents, dd.Contents)
				root.Detections[i] = rd
			}
		}

		for _, ds := range d.DataSources {
			if !slices.ContainsFunc(root.DataSources, func(e datasourceTypes.DataSource) bool {
				return e.ID == ds.ID
			}) {
				root.DataSources = append(root.DataSources, ds)
			}
		}
	}

	return root, nil
}

func (s Session) GetVulnerabilityDataByVulnerabilityID(id vulnerabilityContentTypes.VulnerabilityID, filter dbTypes.Filter) (dbTypes.VulnerabilityData, error) {
	root := dbTypes.VulnerabilityData{ID: string(id)}

	vm, err := s.getVulnerability(id, filter.DataSources)
	if err != nil {
		return dbTypes.VulnerabilityData{}, errors.Wrap(err, "get vulnerability")
	}

	vm = filter.ApplyToVulnerabilities(vm)
	if len(vm) == 0 {
		return root, nil
	}

	if slices.Contains(filter.Contents, dbTypes.FilterContentTypeVulnerabilities) {
		root.Vulnerabilities = []dbTypes.VulnerabilityDataVulnerability{
			{
				ID:       id,
				Contents: vm,
			},
		}
	}

	for rootID := range func() iter.Seq[dataTypes.RootID] {
		return func(yield func(dataTypes.RootID) bool) {
			// Sources often name the same root (e.g. NVD and MITRE both file a
			// CVE under the root of that CVE). Fetching a root again adds
			// nothing to what is merged below, so each root is visited once.
			seen := make(map[dataTypes.RootID]struct{})
			for _, m := range vm {
				for rootID := range m {
					if _, ok := seen[rootID]; ok {
						continue
					}
					seen[rootID] = struct{}{}
					if !yield(rootID) {
						return
					}
				}
			}
		}
	}() {
		d, err := s.GetVulnerabilityData(rootID, dbTypes.Filter{
			Contents:    slices.DeleteFunc(slices.Clone(filter.Contents), func(e dbTypes.FilterContentType) bool { return e == dbTypes.FilterContentTypeVulnerabilities }),
			DataSources: filter.DataSources,
			Ecosystems:  filter.Ecosystems,
			RootIDs:     filter.RootIDs,
		})
		if err != nil {
			return dbTypes.VulnerabilityData{}, errors.Wrapf(err, "get vulnerability data by root id: %s", rootID)
		}

		for _, a := range d.Advisories {
			if !slices.ContainsFunc(root.Advisories, func(e dbTypes.VulnerabilityDataAdvisory) bool {
				return e.ID == a.ID
			}) {
				root.Advisories = append(root.Advisories, a)
			}
		}

		for _, dd := range d.Detections {
			switch i := slices.IndexFunc(root.Detections, func(e dbTypes.VulnerabilityDataDetection) bool { return e.Ecosystem == dd.Ecosystem }); i {
			case -1:
				root.Detections = append(root.Detections, dd)
			default:
				rd := root.Detections[i]
				maps.Copy(rd.Contents, dd.Contents)
				root.Detections[i] = rd
			}
		}

		for _, ds := range d.DataSources {
			if !slices.ContainsFunc(root.DataSources, func(e datasourceTypes.DataSource) bool {
				return e.ID == ds.ID
			}) {
				root.DataSources = append(root.DataSources, ds)
			}
		}
	}

	return root, nil
}

func (s Session) GetVulnerabilityDataByPackage(ecosystem ecosystemTypes.Ecosystem, packages []string, filter dbTypes.Filter) iter.Seq2[dbTypes.VulnerabilityData, error] {
	return func(yield func(dbTypes.VulnerabilityData, error) bool) {
		if filter.ExcludesEcosystem(ecosystem) {
			return
		}

		im := make(map[dataTypes.RootID][]string)
		for _, p := range packages {
			rs, err := s.Storage().GetIndex(ecosystem, p)
			if err != nil {
				if !yield(dbTypes.VulnerabilityData{}, errors.Wrap(err, "get index")) {
					return
				}
				return
			}
			for _, r := range rs {
				if filter.ExcludesRootID(r) {
					continue
				}
				im[r] = append(im[r], p)
			}
		}

		for rootID := range im {
			d, err := s.GetVulnerabilityData(rootID, filter)
			if err != nil {
				if !yield(dbTypes.VulnerabilityData{}, errors.Wrapf(err, "get vulnerability data by root id: %s", rootID)) {
					return
				}
				return
			}

			d.Detections = func() []dbTypes.VulnerabilityDataDetection {
				var ds []dbTypes.VulnerabilityDataDetection
				for _, dd := range d.Detections {
					if dd.Ecosystem == ecosystem {
						ds = append(ds, dbTypes.VulnerabilityDataDetection{
							Ecosystem: dd.Ecosystem,
							Contents:  dd.Contents,
						})
					}
				}
				return ds
			}()

			if !yield(d, nil) {
				return
			}
		}
	}
}

func (s Session) GetVulnerabilityDataByKBID(kbIDs []string, datasources []sourceTypes.SourceID, filter dbTypes.Filter) iter.Seq2[dbTypes.VulnerabilityData, error] {
	return func(yield func(dbTypes.VulnerabilityData, error) bool) {
		if filter.ExcludesEcosystem(ecosystemTypes.EcosystemTypeMicrosoft) {
			return
		}

		// Collect all products from all KB IDs, then deduplicate rootIDs.
		products := make(map[string]struct{})
		for _, kbid := range kbIDs {
			kb, err := s.Storage().GetMicrosoftKB(kbid)
			if err != nil {
				if !yield(dbTypes.VulnerabilityData{}, errors.Wrapf(err, "get microsoft kb %s", kbid)) {
					return
				}
				continue
			}

			if len(datasources) > 0 {
				filtered := make(map[sourceTypes.SourceID]microsoftkbTypes.KB, len(kb))
				for id, v := range kb {
					if slices.Contains(datasources, id) {
						filtered[id] = v
					}
				}
				kb = filtered
			}

			for _, v := range kb {
				for _, p := range v.Products {
					products[p] = struct{}{}
				}
			}
		}

		if len(products) == 0 {
			return
		}

		ecosystem := ecosystemTypes.Ecosystem(ecosystemTypes.EcosystemTypeMicrosoft)

		// Look up rootIDs for all products
		rootIDs := make(map[dataTypes.RootID]struct{})
		for p := range products {
			rs, err := s.Storage().GetIndex(ecosystem, p)
			if err != nil {
				if !yield(dbTypes.VulnerabilityData{}, errors.Wrapf(err, "get index for product %s", p)) {
					return
				}
				continue
			}
			for _, r := range rs {
				if filter.ExcludesRootID(r) {
					continue
				}
				rootIDs[r] = struct{}{}
			}
		}

		for rootID := range rootIDs {
			d, err := s.GetVulnerabilityData(rootID, filter)
			if err != nil {
				if !yield(dbTypes.VulnerabilityData{}, errors.Wrapf(err, "get vulnerability data by root id: %s", rootID)) {
					return
				}
				continue
			}

			// Filter detections to only the microsoft ecosystem
			d.Detections = func() []dbTypes.VulnerabilityDataDetection {
				var ds []dbTypes.VulnerabilityDataDetection
				for _, dd := range d.Detections {
					if dd.Ecosystem == ecosystem {
						ds = append(ds, dbTypes.VulnerabilityDataDetection{
							Ecosystem: dd.Ecosystem,
							Contents:  dd.Contents,
						})
					}
				}
				return ds
			}()

			if !yield(d, nil) {
				return
			}
		}
	}
}

// getAdvisory returns the given sources of the advisory id, or every source
// when sources is empty. Only those sources are decoded and cached.
func (s Session) getAdvisory(id advisoryContentTypes.AdvisoryID, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory, error) {
	if m, ok := s.cache.LoadAdvisory(id, sources); ok {
		return m, nil
	}
	m, err := s.storage.GetAdvisory(id, sources...)
	if err != nil {
		return nil, errors.Wrap(err, "get advisory from db")
	}
	s.cache.StoreAdvisory(id, sources, m)
	return m, nil
}

// getVulnerability returns the given sources of the vulnerability id, or every
// source when sources is empty. Only those sources are decoded and cached.
func (s Session) getVulnerability(id vulnerabilityContentTypes.VulnerabilityID, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability, error) {
	if m, ok := s.cache.LoadVulnerability(id, sources); ok {
		return m, nil
	}
	m, err := s.storage.GetVulnerability(id, sources...)
	if err != nil {
		return nil, errors.Wrap(err, "get vulnerability from db")
	}
	s.cache.StoreVulnerability(id, sources, m)
	return m, nil
}

// GetAttackData fetches the per-source ATT&CK record(s) for (kind, id)
// and resolves one level of within-catalog references so the returned
// AttackData carries embedded {ID, Name, Description} refs alongside
// each Mitigation / Sub-technique / Procedure / etc. The DataSources
// field collects the per-source provenance for the queried record and
// every referenced record contributing to the embedded refs. (kind, id)
// rather than id alone is the composite primary key because pre-2019
// 1:1 mitigation course-of-action records share T#### ids with their
// live Techniques.
func (s Session) GetAttackData(kind kindTypes.Kind, id string) (dbTypes.AttackData, error) {
	d := dbTypes.AttackData{Kind: kind, ID: id}

	primary, err := s.Storage().GetAttack(kind, id)
	if err != nil {
		return dbTypes.AttackData{}, errors.Wrap(err, "get attack")
	}
	if len(primary) == 0 {
		return d, nil
	}

	selfKey := dbTypes.AttackRefID{Kind: kind, ID: id}
	refCache := make(map[sourceTypes.SourceID]map[dbTypes.AttackRefID]attackTypes.Attack, len(primary))
	sourceIDs := make(map[sourceTypes.SourceID]struct{}, len(primary))
	for sid, a := range primary {
		refCache[sid] = map[dbTypes.AttackRefID]attackTypes.Attack{selfKey: a}
		sourceIDs[sid] = struct{}{}
	}
	seenRef := map[dbTypes.AttackRefID]struct{}{selfKey: {}}
	for _, a := range primary {
		for _, ref := range collectAttackRefs(a) {
			if _, ok := seenRef[ref]; ok {
				continue
			}
			seenRef[ref] = struct{}{}
			rm, err := s.Storage().GetAttack(ref.Kind, ref.ID)
			if err != nil {
				return dbTypes.AttackData{}, errors.Wrap(err, "get attack")
			}
			for rsid, ra := range rm {
				if _, ok := primary[rsid]; !ok {
					continue
				}
				refCache[rsid][ref] = ra
			}
		}
	}

	d.Contents = make(map[sourceTypes.SourceID]dbTypes.AttackContent, len(primary))
	for sid, a := range primary {
		d.Contents[sid] = dbTypes.ToAttackContent(a, refCache[sid])
	}

	for sid := range sourceIDs {
		ds, err := s.Storage().GetDataSource(sid)
		if err != nil {
			return dbTypes.AttackData{}, errors.Wrap(err, "get datasource")
		}
		d.DataSources = append(d.DataSources, ds)
	}
	return d, nil
}

// GetCAPECData fetches the per-source CAPEC record(s) for id and
// resolves one level of within-catalog references (ChildOf / ParentOf /
// CanFollow / CanPrecede / PeerOf). Cross-catalog references
// (RelatedCWEs, RelatedAttacks) stay as raw ID strings.
func (s Session) GetCAPECData(id string) (dbTypes.CAPECData, error) {
	d := dbTypes.CAPECData{ID: id}

	primary, err := s.Storage().GetCAPEC(id)
	if err != nil {
		return dbTypes.CAPECData{}, errors.Wrap(err, "get capec")
	}
	if len(primary) == 0 {
		return d, nil
	}

	refCache := make(map[sourceTypes.SourceID]map[string]capecTypes.CAPEC, len(primary))
	sourceIDs := make(map[sourceTypes.SourceID]struct{}, len(primary))
	for sid, c := range primary {
		refCache[sid] = map[string]capecTypes.CAPEC{c.ID: c}
		sourceIDs[sid] = struct{}{}
	}
	seenRef := map[string]struct{}{id: {}}
	for _, c := range primary {
		for _, ref := range collectCAPECRefs(c) {
			if _, ok := seenRef[ref]; ok {
				continue
			}
			seenRef[ref] = struct{}{}
			rm, err := s.Storage().GetCAPEC(ref)
			if err != nil {
				return dbTypes.CAPECData{}, errors.Wrap(err, "get capec")
			}
			for rsid, rc := range rm {
				if _, ok := primary[rsid]; !ok {
					continue
				}
				refCache[rsid][rc.ID] = rc
			}
		}
	}

	d.Contents = make(map[sourceTypes.SourceID]dbTypes.CAPECContent, len(primary))
	for sid, c := range primary {
		d.Contents[sid] = dbTypes.ToCAPECContent(c, refCache[sid])
	}

	for sid := range sourceIDs {
		ds, err := s.Storage().GetDataSource(sid)
		if err != nil {
			return dbTypes.CAPECData{}, errors.Wrap(err, "get datasource")
		}
		d.DataSources = append(d.DataSources, ds)
	}
	return d, nil
}

// GetCWEData fetches the per-source CWE record(s) for id and resolves
// one level of within-catalog references (Weakness.RelatedWeaknesses
// and Category/View.Members). RelatedAttackPatterns (CAPEC IDs) stays
// as raw ID strings since it crosses catalogs.
func (s Session) GetCWEData(id string) (dbTypes.CWEData, error) {
	d := dbTypes.CWEData{ID: id}

	primary, err := s.Storage().GetCWE(id)
	if err != nil {
		return dbTypes.CWEData{}, errors.Wrap(err, "get cwe")
	}
	if len(primary) == 0 {
		return d, nil
	}

	refCache := make(map[sourceTypes.SourceID]map[string]cweTypes.CWE, len(primary))
	sourceIDs := make(map[sourceTypes.SourceID]struct{}, len(primary))
	for sid, w := range primary {
		refCache[sid] = map[string]cweTypes.CWE{w.ID: w}
		sourceIDs[sid] = struct{}{}
	}
	seenRef := map[string]struct{}{id: {}}
	for _, w := range primary {
		for _, ref := range collectCWERefs(w) {
			if _, ok := seenRef[ref]; ok {
				continue
			}
			seenRef[ref] = struct{}{}
			rm, err := s.Storage().GetCWE(ref)
			if err != nil {
				return dbTypes.CWEData{}, errors.Wrap(err, "get cwe")
			}
			for rsid, rw := range rm {
				if _, ok := primary[rsid]; !ok {
					continue
				}
				refCache[rsid][rw.ID] = rw
			}
		}
	}

	d.Contents = make(map[sourceTypes.SourceID]dbTypes.CWEContent, len(primary))
	for sid, w := range primary {
		d.Contents[sid] = dbTypes.ToCWEContent(w, refCache[sid])
	}

	for sid := range sourceIDs {
		ds, err := s.Storage().GetDataSource(sid)
		if err != nil {
			return dbTypes.CWEData{}, errors.Wrap(err, "get datasource")
		}
		d.DataSources = append(d.DataSources, ds)
	}
	return d, nil
}

// by the record's kind-specific fields. Used by Session.GetAttackData
// to walk one level of references and build the AttackRef cache. The
// Kind for each ref is statically determined by the enclosing field
// name (e.g., Technique.Mitigations is always KindMitigation), with
// the single exception of Procedure.AttackerKind which is carried
// inline on the source struct.
func collectAttackRefs(a attackTypes.Attack) []dbTypes.AttackRefID {
	// + 3 for the scalar string fields Technique.Parent /
	// DataComponent.DataSource / Analytic.DetectionStrategy.
	out := make([]dbTypes.AttackRefID, 0, len(a.Technique.Mitigations)+
		len(a.Technique.Subtechniques)+
		len(a.Technique.AssetsTargeted)+
		len(a.Technique.DetectionStrategies)+
		len(a.Technique.Tactics)+
		len(a.Technique.Procedures)+
		len(a.Tactic.Techniques)+
		len(a.Mitigation.TechniquesMitigated)+
		len(a.Group.TechniquesUsed)+
		len(a.Group.SoftwaresUsed)+
		len(a.Group.CampaignsAttributed)+
		len(a.Software.TechniquesUsed)+
		len(a.Software.GroupsUsing)+
		len(a.Software.CampaignsUsing)+
		len(a.Campaign.TechniquesUsed)+
		len(a.Campaign.GroupsAttributed)+
		len(a.Campaign.SoftwaresUsed)+
		len(a.Asset.TechniquesTargeting)+
		len(a.DetectionStrategy.Analytics)+
		len(a.DetectionStrategy.TechniquesDetected)+
		len(a.AttackDataSource.DataComponents)+
		3)
	// Technique
	for _, r := range a.Technique.Mitigations {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Mitigation, ID: r.ID})
		}
	}
	for _, id := range a.Technique.Subtechniques {
		if id != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: id})
		}
	}
	for _, r := range a.Technique.AssetsTargeted {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Asset, ID: r.ID})
		}
	}
	for _, r := range a.Technique.DetectionStrategies {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.DetectStrategy, ID: r.ID})
		}
	}
	for _, tr := range a.Technique.Tactics {
		if tr.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Tactic, ID: tr.ID})
		}
	}
	if a.Technique.Parent != "" {
		out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: a.Technique.Parent})
	}
	for _, p := range a.Technique.Procedures {
		if p.AttackerID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: p.AttackerKind, ID: p.AttackerID})
		}
	}
	// Tactic
	for _, id := range a.Tactic.Techniques {
		if id != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: id})
		}
	}
	// Mitigation
	for _, r := range a.Mitigation.TechniquesMitigated {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: r.ID})
		}
	}
	// Group
	for _, t := range a.Group.TechniquesUsed {
		if t.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: t.ID})
		}
	}
	for _, r := range a.Group.SoftwaresUsed {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Software, ID: r.ID})
		}
	}
	for _, r := range a.Group.CampaignsAttributed {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Campaign, ID: r.ID})
		}
	}
	// Software
	for _, t := range a.Software.TechniquesUsed {
		if t.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: t.ID})
		}
	}
	for _, r := range a.Software.GroupsUsing {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Group, ID: r.ID})
		}
	}
	for _, r := range a.Software.CampaignsUsing {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Campaign, ID: r.ID})
		}
	}
	// Campaign
	for _, t := range a.Campaign.TechniquesUsed {
		if t.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: t.ID})
		}
	}
	for _, r := range a.Campaign.GroupsAttributed {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Group, ID: r.ID})
		}
	}
	for _, r := range a.Campaign.SoftwaresUsed {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Software, ID: r.ID})
		}
	}
	// Asset
	for _, r := range a.Asset.TechniquesTargeting {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: r.ID})
		}
	}
	// DetectionStrategy
	for _, id := range a.DetectionStrategy.Analytics {
		if id != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Analytic, ID: id})
		}
	}
	for _, r := range a.DetectionStrategy.TechniquesDetected {
		if r.ID != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.Technique, ID: r.ID})
		}
	}
	// DataSource (kind)
	for _, id := range a.AttackDataSource.DataComponents {
		if id != "" {
			out = append(out, dbTypes.AttackRefID{Kind: kindTypes.DataComponent, ID: id})
		}
	}
	// DataComponent
	if a.DataComponent.DataSource != "" {
		out = append(out, dbTypes.AttackRefID{Kind: kindTypes.DataSource, ID: a.DataComponent.DataSource})
	}
	// Analytic
	if a.Analytic.DetectionStrategy != "" {
		out = append(out, dbTypes.AttackRefID{Kind: kindTypes.DetectStrategy, ID: a.Analytic.DetectionStrategy})
	}
	return out
}

// collectCAPECRefs returns every CAPEC external ID referenced by the
// record's relationship fields. RelatedCWEs / RelatedAttacks are
// cross-catalog and intentionally not included.
func collectCAPECRefs(c capecTypes.CAPEC) []string {
	return slices.DeleteFunc(
		slices.Concat(c.ChildOf, c.ParentOf, c.CanFollow, c.CanPrecede, c.PeerOf),
		func(s string) bool { return s == "" },
	)
}

// collectCWERefs returns every CWE ID referenced by the record's
// Weakness.RelatedWeaknesses, Category.Members and View.Members.
// RelatedAttackPatterns (CAPEC IDs) is cross-catalog and not included.
func collectCWERefs(c cweTypes.CWE) []string {
	out := make([]string, 0, len(c.Weakness.RelatedWeaknesses)+len(c.Category.Members)+len(c.View.Members))
	for _, rw := range c.Weakness.RelatedWeaknesses {
		if rw.CWEID != "" {
			out = append(out, rw.CWEID)
		}
	}
	for _, m := range c.Category.Members {
		if m.CWEID != "" {
			out = append(out, m.CWEID)
		}
	}
	for _, m := range c.View.Members {
		if m.CWEID != "" {
			out = append(out, m.CWEID)
		}
	}
	return out
}
