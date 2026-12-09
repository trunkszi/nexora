if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR OR
   (DEFINED VCPKG_MANIFEST_MODE AND NOT VCPKG_MANIFEST_MODE))
  return()
endif()

set(_nexora_default_overlay "$ENV{HOME}/.local/trunkszi-vcpkg")
if((NOT VCPKG_OVERLAY_PORTS OR VCPKG_OVERLAY_PORTS STREQUAL _nexora_default_overlay) AND
   NOT "$ENV{VCPKG_OVERLAY_PORTS}" STREQUAL "")
  set(VCPKG_OVERLAY_PORTS "$ENV{VCPKG_OVERLAY_PORTS}")
endif()
if(VCPKG_OVERLAY_PORTS)
  cmake_path(CONVERT "${VCPKG_OVERLAY_PORTS}" TO_CMAKE_PATH_LIST VCPKG_OVERLAY_PORTS NORMALIZE)
endif()
if(VCPKG_OVERLAY_PORTS AND NOT VCPKG_OVERLAY_PORTS STREQUAL _nexora_default_overlay)
  foreach(_nexora_overlay IN LISTS VCPKG_OVERLAY_PORTS)
    if(NOT IS_DIRECTORY "${_nexora_overlay}")
      message(FATAL_ERROR "VCPKG_OVERLAY_PORTS directory does not exist: ${_nexora_overlay}")
    endif()
  endforeach()
  return()
endif()

function(_nexora_clone_vcpkg_overlay destination)
  cmake_path(GET destination PARENT_PATH parent)
  file(MAKE_DIRECTORY "${parent}")
  # Keep concurrent configures from publishing partial or competing clones.
  file(LOCK "${parent}/.trunkszi-vcpkg.lock" GUARD FUNCTION TIMEOUT 180)
  if(IS_DIRECTORY "${destination}")
    return()
  endif()
  if(EXISTS "${destination}" OR IS_SYMLINK "${destination}")
    message(FATAL_ERROR "Cannot install the overlay at ${destination}: path already exists")
  endif()

  string(RANDOM LENGTH 16 ALPHABET 0123456789abcdef nonce)
  set(stage "${parent}/.trunkszi-vcpkg-${nonce}")
  foreach(url IN ITEMS "https://github.com/trunkszi/vcpkg.git" "git@github.com:trunkszi/vcpkg.git")
    execute_process(COMMAND "${CMAKE_COMMAND}" -E env GIT_TERMINAL_PROMPT=0
      git -c "core.sshCommand=ssh -o BatchMode=yes" clone -- "${url}" "${stage}"
      TIMEOUT 180 RESULT_VARIABLE clone_result OUTPUT_QUIET
      ERROR_VARIABLE clone_error ERROR_STRIP_TRAILING_WHITESPACE)
    if(clone_result STREQUAL "0")
      file(RENAME "${stage}" "${destination}" RESULT rename_result)
      if(NOT rename_result STREQUAL "0")
        file(REMOVE_RECURSE "${stage}")
        message(FATAL_ERROR "Cannot publish the overlay at ${destination}: ${rename_result}")
      endif()
      return()
    endif()
    file(REMOVE_RECURSE "${stage}")
  endforeach()
  message(FATAL_ERROR
    "Cannot clone trunkszi/vcpkg into ${destination} (${clone_result}). Git reported:\n${clone_error}")
endfunction()

if(NOT IS_DIRECTORY "${_nexora_default_overlay}")
  _nexora_clone_vcpkg_overlay("${_nexora_default_overlay}")
endif()
set(VCPKG_OVERLAY_PORTS "${_nexora_default_overlay}")
