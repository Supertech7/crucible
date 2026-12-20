#pragma once

// Linux eBPF helper-function ID -> name resolver (header-only).
// Complements include/dc/ebpf.hpp so lifted BPF helper calls render with
// readable symbolic names instead of raw numeric IDs.

#include <cstdint>
#include <string>

namespace dc {
namespace ebpf {

// Returns the standard Linux kernel BPF helper name for `id`, or nullptr
// if the ID is unknown / not in the built-in table.
inline const char* bpfHelperName(uint32_t id) {
    switch (id) {
        case 1:   return "bpf_map_lookup_elem";
        case 2:   return "bpf_map_update_elem";
        case 3:   return "bpf_map_delete_elem";
        case 4:   return "bpf_probe_read";
        case 5:   return "bpf_ktime_get_ns";
        case 6:   return "bpf_trace_printk";
        case 7:   return "bpf_get_prandom_u32";
        case 8:   return "bpf_get_smp_processor_id";
        case 9:   return "bpf_skb_store_bytes";
        case 10:  return "bpf_l3_csum_replace";
        case 11:  return "bpf_l4_csum_replace";
        case 12:  return "bpf_tail_call";
        case 13:  return "bpf_clone_redirect";
        case 14:  return "bpf_get_current_pid_tgid";
        case 15:  return "bpf_get_current_uid_gid";
        case 16:  return "bpf_get_current_comm";
        case 17:  return "bpf_get_cgroup_classid";
        case 18:  return "bpf_skb_vlan_push";
        case 19:  return "bpf_skb_vlan_pop";
        case 20:  return "bpf_skb_get_tunnel_key";
        case 21:  return "bpf_skb_set_tunnel_key";
        case 22:  return "bpf_perf_event_read";
        case 23:  return "bpf_redirect";
        case 24:  return "bpf_get_route_realm";
        case 25:  return "bpf_perf_event_output";
        case 26:  return "bpf_skb_load_bytes";
        case 27:  return "bpf_get_stackid";
        case 28:  return "bpf_csum_diff";
        case 29:  return "bpf_skb_get_tunnel_opt";
        case 30:  return "bpf_skb_set_tunnel_opt";
        case 31:  return "bpf_skb_change_proto";
        case 32:  return "bpf_skb_change_type";
        case 33:  return "bpf_skb_under_cgroup";
        case 34:  return "bpf_get_hash_recalc";
        case 35:  return "bpf_get_current_task";
        case 36:  return "bpf_probe_write_user";
        case 37:  return "bpf_current_task_under_cgroup";
        case 38:  return "bpf_skb_change_tail";
        case 39:  return "bpf_skb_pull_data";
        case 40:  return "bpf_csum_update";
        case 41:  return "bpf_set_hash_invalid";
        case 42:  return "bpf_get_numa_node_id";
        case 43:  return "bpf_skb_change_head";
        case 44:  return "bpf_xdp_adjust_head";
        case 45:  return "bpf_probe_read_str";
        case 46:  return "bpf_get_socket_cookie";
        case 47:  return "bpf_get_socket_uid";
        case 48:  return "bpf_set_hash";
        case 49:  return "bpf_setsockopt";
        case 50:  return "bpf_skb_adjust_room";
        case 51:  return "bpf_redirect_map";
        case 52:  return "bpf_sk_redirect_map";
        case 53:  return "bpf_sock_map_update";
        case 54:  return "bpf_xdp_adjust_meta";
        case 55:  return "bpf_perf_event_read_value";
        case 56:  return "bpf_perf_prog_read_value";
        case 57:  return "bpf_getsockopt";
        case 58:  return "bpf_override_return";
        case 59:  return "bpf_sock_ops_cb_flags_set";
        case 60:  return "bpf_msg_redirect_map";
        case 61:  return "bpf_msg_apply_bytes";
        case 62:  return "bpf_msg_cork_bytes";
        case 63:  return "bpf_msg_pull_data";
        case 64:  return "bpf_bind";
        case 65:  return "bpf_xdp_adjust_tail";
        case 66:  return "bpf_skb_get_xfrm_state";
        case 67:  return "bpf_get_stack";
        case 68:  return "bpf_skb_load_bytes_relative";
        case 69:  return "bpf_fib_lookup";
        case 70:  return "bpf_sock_hash_update";
        case 71:  return "bpf_msg_redirect_hash";
        case 72:  return "bpf_sk_redirect_hash";
        case 73:  return "bpf_lwt_push_encap";
        case 74:  return "bpf_lwt_seg6_store_bytes";
        case 75:  return "bpf_lwt_seg6_adjust_srh";
        case 76:  return "bpf_lwt_seg6_action";
        case 77:  return "bpf_rc_repeat";
        case 78:  return "bpf_rc_keydown";
        case 79:  return "bpf_skb_cgroup_id";
        case 80:  return "bpf_get_current_cgroup_id";
        case 81:  return "bpf_get_local_storage";
        case 82:  return "bpf_sk_select_reuseport";
        case 83:  return "bpf_skb_ancestor_cgroup_id";
        case 84:  return "bpf_sk_lookup_tcp";
        case 85:  return "bpf_sk_lookup_udp";
        case 86:  return "bpf_sk_release";
        case 87:  return "bpf_map_push_elem";
        case 88:  return "bpf_map_pop_elem";
        case 89:  return "bpf_map_peek_elem";
        case 90:  return "bpf_msg_push_data";
        case 91:  return "bpf_msg_pop_data";
        case 92:  return "bpf_rc_pointer_rel";
        case 93:  return "bpf_spin_lock";
        case 94:  return "bpf_spin_unlock";
        case 95:  return "bpf_sk_fullsock";
        case 96:  return "bpf_tcp_sock";
        case 97:  return "bpf_skb_ecn_set_ce";
        case 98:  return "bpf_get_listener_sock";
        case 99:  return "bpf_skc_lookup_tcp";
        case 100: return "bpf_tcp_check_syncookie";
        case 101: return "bpf_sysctl_get_name";
        case 102: return "bpf_sysctl_get_current_value";
        case 103: return "bpf_sysctl_get_new_value";
        case 104: return "bpf_sysctl_set_new_value";
        case 105: return "bpf_strtol";
        case 106: return "bpf_strtoul";
        case 107: return "bpf_sk_storage_get";
        case 108: return "bpf_sk_storage_delete";
        case 109: return "bpf_send_signal";
        case 110: return "bpf_tcp_gen_syncookie";
        case 111: return "bpf_skb_output";
        case 112: return "bpf_probe_read_user";
        case 113: return "bpf_probe_read_kernel";
        case 114: return "bpf_probe_read_user_str";
        case 115: return "bpf_probe_read_kernel_str";
        case 116: return "bpf_tcp_send_ack";
        case 117: return "bpf_send_signal_thread";
        case 118: return "bpf_jiffies64";
        case 119: return "bpf_read_branch_records";
        case 120: return "bpf_get_ns_current_pid_tgid";
        case 121: return "bpf_xdp_output";
        case 122: return "bpf_get_netns_cookie";
        case 123: return "bpf_get_current_ancestor_cgroup_id";
        case 124: return "bpf_sk_assign";
        case 125: return "bpf_ktime_get_boot_ns";
        case 126: return "bpf_seq_printf";
        case 127: return "bpf_seq_write";
        case 128: return "bpf_sk_cgroup_id";
        case 129: return "bpf_sk_ancestor_cgroup_id";
        case 130: return "bpf_ringbuf_output";
        case 131: return "bpf_ringbuf_reserve";
        case 132: return "bpf_ringbuf_submit";
        case 133: return "bpf_ringbuf_discard";
        default:  return nullptr;
    }
}

// Formats a helper call target name, falling back to "bpf_helper_<id>"
// when `id` is not present in bpfHelperName().
inline std::string formatHelperCall(uint32_t id) {
    if (const char* name = bpfHelperName(id)) return std::string(name);
    return "bpf_helper_" + std::to_string(id);
}

}  // namespace ebpf
}  // namespace dc
