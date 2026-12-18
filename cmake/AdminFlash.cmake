# SPDX-License-Identifier: Apache-2.0
# Adapt only the legacy two-byte reply, not the filesystem API. Run after
# apply_applet_policies() so both builds retain their reset policy.
function(apply_admin_flash)
    get_target_property(sources canokey-core SOURCES)
    set(admin "${sources}")
    list(FILTER admin INCLUDE REGEX "/admin\\.c$")
    list(LENGTH admin count)
    if(NOT count EQUAL 1)
        message(FATAL_ERROR "Review Core Admin source layout")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${admin}")
    file(READ "${admin}" original)
    string(REPLACE "  RDATA[0] = get_fs_usage();\n  RDATA[1] = get_fs_size();" [=[  const int used = get_fs_usage();
  const int total = get_fs_size();
  if (used < 0 || total < 0) return -1;
  RDATA[0] = used > 255 ? 255 : used;
  RDATA[1] = total > 255 ? 255 : total;]=] adapted "${original}")
    if(adapted STREQUAL original)
        message(FATAL_ERROR "Review Core Admin flash usage encoding")
    endif()
    set(output "${CMAKE_CURRENT_BINARY_DIR}/admin-flash.c")
    file(CONFIGURE OUTPUT "${output}" CONTENT "${adapted}" @ONLY)
    get_target_property(core_dir canokey-core SOURCE_DIR)
    set_source_files_properties("${output}" TARGET_DIRECTORY canokey-core
        PROPERTIES COMPILE_OPTIONS "-iquote${core_dir}/applets/admin")
    list(REMOVE_ITEM sources "${admin}")
    set_property(TARGET canokey-core PROPERTY SOURCES "${sources};${output}")
endfunction()
apply_admin_flash()
