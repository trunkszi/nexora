include_guard(GLOBAL)

function(nexora_enable_sanitizers target)
  if(NEXORA_ENABLE_SANITIZERS)
    set(options -fsanitize=address,undefined -fno-sanitize-recover=all)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
      # The vptr check of GCC reads RTTI, which every nexora target disables.
      list(APPEND options -fno-sanitize=vptr)
    endif()
    target_compile_options(${target} PRIVATE ${options} -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE ${options})
  endif()
endfunction()
