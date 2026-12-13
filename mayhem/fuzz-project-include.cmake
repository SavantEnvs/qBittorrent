# Injected after upstream's project(qBittorrent) call (CMAKE_PROJECT_qBittorrent_INCLUDE);
# runs mayhem/harnesses.cmake once upstream's CMakeLists.txt has defined every target.
cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL include "${CMAKE_SOURCE_DIR}/mayhem/harnesses.cmake")
