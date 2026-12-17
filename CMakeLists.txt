cmake_minimum_required(VERSION 3.22)

project(AgentLensMacOS VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(APPLE)
  enable_language(OBJCXX)
  set(CMAKE_OBJCXX_STANDARD 20)
  set(CMAKE_OBJCXX_STANDARD_REQUIRED ON)
  set(CMAKE_OBJCXX_EXTENSIONS OFF)
  if(NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "15.0" CACHE STRING "Minimum macOS deployment target")
  endif()
endif()

if(APPLE)
  set(_agentlens_macos_default ON)
else()
  set(_agentlens_macos_default OFF)
endif()

option(AGENTLENS_BUILD_TESTS "Build unit and integration tests" ON)
option(AGENTLENS_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(AGENTLENS_ENABLE_ESF "Build the macOS Endpoint Security adapter" ${_agentlens_macos_default})
option(AGENTLENS_ENABLE_NETWORK_EXTENSION "Expose the Network Extension source scaffold in build capabilities" ${_agentlens_macos_default})

set(AGENTLENS_HAVE_ESF 0)
if(APPLE AND AGENTLENS_ENABLE_ESF)
  set(AGENTLENS_HAVE_ESF 1)
endif()

set(AGENTLENS_HAVE_NETWORK_EXTENSION 0)
if(APPLE AND AGENTLENS_ENABLE_NETWORK_EXTENSION)
  set(AGENTLENS_HAVE_NETWORK_EXTENSION 1)
endif()

find_package(Threads REQUIRED)

function(agentlens_configure_target target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4)
    if(AGENTLENS_WARNINGS_AS_ERRORS)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    if(AGENTLENS_WARNINGS_AS_ERRORS)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/config/rules.json" AGENTLENS_DEFAULT_RULES_JSON)
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/default_rules.hpp.in"
  "${CMAKE_CURRENT_BINARY_DIR}/generated/agentlens/default_rules_generated.hpp"
  @ONLY
)

set(AGENTLENS_CORE_SOURCES
  core/src/agent/session_tracker.cpp
  core/src/event/event.cpp
  core/src/event/event_json.cpp
  core/src/event/sequence_tracker.cpp
  core/src/pipeline/event_pipeline.cpp
  core/src/pipeline/rotating_file.cpp
  core/src/platform/platform.cpp
  core/src/policy/policy_engine.cpp
  core/src/process/lineage.cpp
  core/src/util/json.cpp
  core/src/util/strings.cpp
  core/src/util/time.cpp
  core/src/util/ulid.cpp
)

add_library(agentlens_core STATIC ${AGENTLENS_CORE_SOURCES})
add_library(AgentLens::Core ALIAS agentlens_core)
target_include_directories(agentlens_core
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/core/include"
    "${CMAKE_CURRENT_BINARY_DIR}/generated"
)
target_compile_definitions(agentlens_core
  PUBLIC
    AGENTLENS_HAVE_ENDPOINT_SECURITY=${AGENTLENS_HAVE_ESF}
    AGENTLENS_HAVE_NETWORK_EXTENSION=${AGENTLENS_HAVE_NETWORK_EXTENSION}
)
target_link_libraries(agentlens_core PUBLIC Threads::Threads)
agentlens_configure_target(agentlens_core)

if(AGENTLENS_HAVE_ESF)
  set(AGENTLENS_MACOS_SOURCES
    platform/macos/endpoint_security/ESClient.mm
    platform/macos/endpoint_security/ESMessageConverter.mm
    platform/macos/endpoint_security/ProcessMonitor.mm
    platform/macos/endpoint_security/FileMonitor.mm
    platform/macos/endpoint_security/Authorization.mm
  )
  add_library(agentlens_platform_macos STATIC ${AGENTLENS_MACOS_SOURCES})
  add_library(AgentLens::MacOSPlatform ALIAS agentlens_platform_macos)
  target_include_directories(agentlens_platform_macos
    PUBLIC
      "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos"
  )
  target_compile_options(agentlens_platform_macos PRIVATE -fblocks)
  target_link_libraries(agentlens_platform_macos
    PUBLIC
      agentlens_core
    PRIVATE
      "-lEndpointSecurity"
      "-lbsm"
      "-framework Foundation"
      "-framework Security"
  )
  agentlens_configure_target(agentlens_platform_macos)
endif()

add_executable(agentlensd
  cli/agentlensd.cpp
  cli/demo_scenario.cpp
)
target_include_directories(agentlensd PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/cli")
if(AGENTLENS_HAVE_ESF)
  target_include_directories(agentlensd PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos")
  target_link_libraries(agentlensd PRIVATE agentlens_platform_macos)
else()
  target_link_libraries(agentlensd PRIVATE agentlens_core)
endif()
agentlens_configure_target(agentlensd)

add_executable(agentlensctl cli/agentlensctl.cpp)
target_link_libraries(agentlensctl PRIVATE agentlens_core)
agentlens_configure_target(agentlensctl)

if(AGENTLENS_BUILD_TESTS)
  include(CTest)
  enable_testing()
  add_subdirectory(tests)
endif()

include(GNUInstallDirs)
install(TARGETS agentlensd agentlensctl RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES config/rules.json DESTINATION "${CMAKE_INSTALL_DATADIR}/agentlens")
