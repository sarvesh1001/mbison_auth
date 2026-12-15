package auth

import "strings"

type Mask uint64

const (
	PermPlatformCompanyView        Mask = 1 << 0
	PermPlatformCompanyCreate      Mask = 1 << 1
	PermPlatformCompanyUpdate      Mask = 1 << 2
	PermPlatformCompanySuspend     Mask = 1 << 3
	PermPlatformCompanyActivate    Mask = 1 << 4
	PermPlatformCompanyClose       Mask = 1 << 5
	PermPlatformCompanyImpersonate Mask = 1 << 6
	PermPlatformSubscriptionView   Mask = 1 << 7
	PermPlatformSubscriptionManage Mask = 1 << 8
	PermPlatformBillingView        Mask = 1 << 9
	PermPlatformBillingManage      Mask = 1 << 10
	PermPlatformAdminUserView      Mask = 1 << 11
	PermPlatformAdminUserManage    Mask = 1 << 12
	PermPlatformDeviceRevoke       Mask = 1 << 13
	PermPlatformAuditView          Mask = 1 << 14

	PermStoreItemView         Mask = 1 << 15
	PermStoreItemCreate       Mask = 1 << 16
	PermStoreItemUpdate       Mask = 1 << 17
	PermStoreItemDelete       Mask = 1 << 18
	PermStoreCategoryView     Mask = 1 << 19
	PermStoreCategoryManage   Mask = 1 << 20
	PermStoreGodownView       Mask = 1 << 21
	PermStoreGodownManage     Mask = 1 << 22
	PermStoreDepartmentView   Mask = 1 << 23
	PermStoreDepartmentManage Mask = 1 << 24

	PermStoreIssueCreate       Mask = 1 << 25
	PermStoreIssueViewOwn      Mask = 1 << 26
	PermStoreIssueViewAll      Mask = 1 << 27
	PermStoreIssueApprove      Mask = 1 << 28
	PermStoreReceiveCreate     Mask = 1 << 29
	PermStoreReturnCreate      Mask = 1 << 30
	PermStoreAdjustmentCreate  Mask = 1 << 31
	PermStoreAdjustmentApprove Mask = 1 << 32

	PermStoreCountCreate  Mask = 1 << 33
	PermStoreCountViewOwn Mask = 1 << 34
	PermStoreCountApprove Mask = 1 << 35

	PermStoreOutputCreate Mask = 1 << 36
	PermStoreOutputView   Mask = 1 << 37

	PermStoreConsumptionViewOwn       Mask = 1 << 38
	PermStoreConsumptionViewAll       Mask = 1 << 39
	PermStoreReportLeak               Mask = 1 << 40
	PermStoreReportConsumptionPerUnit Mask = 1 << 41
	PermStoreReportDeadstock          Mask = 1 << 42
	PermStoreReportExport             Mask = 1 << 43

	PermStoreReorderView   Mask = 1 << 44
	PermStoreReorderManage Mask = 1 << 45
	PermStoreVendorView    Mask = 1 << 46
	PermStoreVendorManage  Mask = 1 << 47

	PermStoreUserView       Mask = 1 << 48
	PermStoreUserManage     Mask = 1 << 49
	PermStoreDeviceView     Mask = 1 << 50
	PermStoreDeviceRevoke   Mask = 1 << 51
	PermStoreSettingsView   Mask = 1 << 52
	PermStoreSettingsManage Mask = 1 << 53
	PermStoreBOMView          Mask = 1 << 54
	PermStoreBOMManage        Mask = 1 << 55
	PermStoreProductionManage Mask = 1 << 56
	PermStoreProductionResolve Mask = 1 << 57
)

const (
	MaskNone        Mask = 0
	MaskAll         Mask = (1 << 58) - 1
	MaskPlatformAll Mask = (1 << 15) - 1
	MaskStoreAll    Mask = MaskAll &^ MaskPlatformAll
)

func (m Mask) Has(p Mask) bool    { return m&p == p }
func (m Mask) HasAny(p Mask) bool { return m&p != 0 }
func (m Mask) IsZero() bool       { return m == 0 }
func (m Mask) Add(p Mask) Mask    { return m | p }
func (m Mask) Remove(p Mask) Mask { return m &^ p }

var permByName = map[string]Mask{
	"platform.company.view": PermPlatformCompanyView, "platform.company.create": PermPlatformCompanyCreate,
	"platform.company.update": PermPlatformCompanyUpdate, "platform.company.suspend": PermPlatformCompanySuspend,
	"platform.company.activate": PermPlatformCompanyActivate, "platform.company.close": PermPlatformCompanyClose,
	"platform.company.impersonate": PermPlatformCompanyImpersonate, "platform.subscription.view": PermPlatformSubscriptionView,
	"platform.subscription.manage": PermPlatformSubscriptionManage, "platform.billing.view": PermPlatformBillingView,
	"platform.billing.manage": PermPlatformBillingManage, "platform.admin_user.view": PermPlatformAdminUserView,
	"platform.admin_user.manage": PermPlatformAdminUserManage, "platform.device.revoke": PermPlatformDeviceRevoke,
	"platform.audit.view": PermPlatformAuditView,
	"store.item.view":     PermStoreItemView, "store.item.create": PermStoreItemCreate,
	"store.item.update": PermStoreItemUpdate, "store.item.delete": PermStoreItemDelete,
	"store.category.view": PermStoreCategoryView, "store.category.manage": PermStoreCategoryManage,
	"store.godown.view": PermStoreGodownView, "store.godown.manage": PermStoreGodownManage,
	"store.department.view": PermStoreDepartmentView, "store.department.manage": PermStoreDepartmentManage,
	"store.issue.create": PermStoreIssueCreate, "store.issue.view_own": PermStoreIssueViewOwn,
	"store.issue.view_all": PermStoreIssueViewAll, "store.issue.approve": PermStoreIssueApprove,
	"store.receive.create": PermStoreReceiveCreate, "store.return.create": PermStoreReturnCreate,
	"store.adjustment.create": PermStoreAdjustmentCreate, "store.adjustment.approve": PermStoreAdjustmentApprove,
	"store.count.create": PermStoreCountCreate, "store.count.view_own": PermStoreCountViewOwn, "store.count.approve": PermStoreCountApprove,
	"store.output.create": PermStoreOutputCreate, "store.output.view": PermStoreOutputView,
	"store.consumption.view_own": PermStoreConsumptionViewOwn, "store.consumption.view_all": PermStoreConsumptionViewAll,
	"store.report.leak": PermStoreReportLeak, "store.report.consumption_per_unit": PermStoreReportConsumptionPerUnit,
	"store.report.deadstock": PermStoreReportDeadstock, "store.report.export": PermStoreReportExport,
	"store.reorder.view": PermStoreReorderView, "store.reorder.manage": PermStoreReorderManage,
	"store.vendor.view": PermStoreVendorView, "store.vendor.manage": PermStoreVendorManage,
	"store.user.view": PermStoreUserView, "store.user.manage": PermStoreUserManage,
	"store.device.view": PermStoreDeviceView, "store.device.revoke": PermStoreDeviceRevoke,
	"store.settings.view": PermStoreSettingsView, "store.settings.manage": PermStoreSettingsManage,
	"store.bom.view": PermStoreBOMView, "store.bom.manage": PermStoreBOMManage,
	"store.production.manage": PermStoreProductionManage, "store.production.resolve": PermStoreProductionResolve,
}

func PermFromName(name string) (Mask, bool) { m, ok := permByName[name]; return m, ok }

func MaskFromNames(names []string) Mask {
	var m Mask
	for _, n := range names {
		if p, ok := permByName[n]; ok {
			m |= p
		}
	}
	return m
}

func NamesFromMask(m Mask) []string {
	out := make([]string, 0, 8)
	for name, bit := range permByName {
		if m.Has(bit) {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

func NamesWithPrefix(m Mask, prefix string) []string {
	out := make([]string, 0, 8)
	for name, bit := range permByName {
		if m.Has(bit) && strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}
