# ADS (Qt Advanced Docking System) fix applied after the download (PATCH_COMMAND).
#
# Under X11, ADS creates the floating window of a detached panel as a child of the dock
# manager then calls winId() on it. With Qt 6.12, this makes the manager and its
# areas native; when a page's layout is then restored, these native windows are left
# orphaned: pieces of other pages drawn on top, frozen page, and the warning
# "QWidgetWindow(…) must be a top level window" at each context menu.
# ADS already creates these windows without a parent under Wayland: we do the same everywhere (the manager
# deletes them itself and keeps them on top under X11).
set(file "${CMAKE_CURRENT_SOURCE_DIR}/src/FloatingDockContainer.cpp")
file(READ "${file}" text)
set(before "tFloatingWidgetBase(internal::isWayland() ? nullptr : static_cast<QWidget*>(DockManager)),")
set(after "tFloatingWidgetBase(nullptr), // Hydra64 : sans parent partout (cmake/patch-qtads.cmake)")
string(FIND "${text}" "${after}" done)
if(done EQUAL -1)
    string(FIND "${text}" "${before}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "patch-qtads : ligne attendue introuvable dans ${file} (version d'ADS changée ?)")
    endif()
    string(REPLACE "${before}" "${after}" text "${text}")
    file(WRITE "${file}" "${text}")
    message(STATUS "patch-qtads : fenêtres flottantes sans parent")
endif()

# Second fix: panel pinned to a side bar ("auto hide") without focus highlighting.
#
# CAutoHideSideBar::insertDockWidget() calls dockFocusController() without checking that it exists, but
# it is only created when the FocusHighlighting option is on, which is not our case. The call through a
# null pointer goes unnoticed in an optimised build and crashes under AddressSanitizer.
set(file "${CMAKE_CURRENT_SOURCE_DIR}/src/AutoHideSideBar.cpp")
file(READ "${file}" text)
set(before "DockWidget->dockManager()->dockFocusController()->clearDockWidgetFocus(DockWidget);")
set(after "if (auto* Focus = DockWidget->dockManager()->dockFocusController()) Focus->clearDockWidgetFocus(DockWidget); // cmake/patch-qtads.cmake")
string(FIND "${text}" "${after}" done)
if(done EQUAL -1)
    string(FIND "${text}" "${before}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "patch-qtads : ligne attendue introuvable dans ${file} (version d'ADS changée ?)")
    endif()
    string(REPLACE "${before}" "${after}" text "${text}")
    file(WRITE "${file}" "${text}")
    message(STATUS "patch-qtads : contrôleur de focus absent toléré")
endif()

# Third fix: destroying the dock manager (undefined behaviour reported by UBSan).
#
# CDockManager derives from CDockContainerWidget, and its DockManager pointer points to itself. When the
# manager is destroyed, ~CDockContainerWidget() calls d->DockManager->removeDockContainer(this) on an object
# that is no longer a CDockManager ("member call ... which does not point to an object of type 'CDockManager'").
# The manager never registered itself in its own list (see the constructor): we record at construction that the
# container is the manager and skip the call for it (without reading the pointer, the cast being the defect).
set(file "${CMAKE_CURRENT_SOURCE_DIR}/src/DockContainerWidget.cpp")
file(READ "${file}" text)
set(marker "IsDockManager = false; // cmake/patch-qtads.cmake")
string(FIND "${text}" "${marker}" done)
if(done EQUAL -1)
    string(REPLACE "\r\n" "\n" text "${text}") # ADS's file has CRLF line endings
    function(patch_replace before after)
        string(FIND "${text}" "${before}" found)
        if(found EQUAL -1)
            message(FATAL_ERROR "patch-qtads : ligne attendue introuvable dans ${file} (version d'ADS changée ?)")
        endif()
        string(REPLACE "${before}" "${after}" text "${text}")
        set(text "${text}" PARENT_SCOPE)
    endfunction()
    patch_replace("\tQPointer<CDockManager> DockManager;\n"
                  "\tQPointer<CDockManager> DockManager;\n\tbool ${marker}\n")
    patch_replace("\td->DockManager = DockManager;\n"
                  "\td->DockManager = DockManager;\n\td->IsDockManager = DockManager == this;\n")
    patch_replace("CDockContainerWidget::~CDockContainerWidget()\n{\n\tif (d->DockManager)\n"
                  "CDockContainerWidget::~CDockContainerWidget()\n{\n\tif (!d->IsDockManager && d->DockManager)\n")
    file(WRITE "${file}" "${text}")
    message(STATUS "patch-qtads : destruction du gestionnaire sans comportement indéfini")
endif()

# Fourth fix: floating windows deleted before the dock manager is first shown.
#
# Restoring a saved layout can delete floating windows before the manager's first showEvent(). If the event
# loop runs in between, their deleteLater() executes, but CDockManager::removeFloatingWidget() only takes them
# out of FloatingWidgets: showEvent() then walks UninitializedFloatingWidgets and HiddenFloatingWidgets and
# uses deleted windows. Remove them from those two lists as well.
set(file "${CMAKE_CURRENT_SOURCE_DIR}/src/DockManager.cpp")
file(READ "${file}" text)
set(before "int removed = d->FloatingWidgets.removeAll(FloatingWidget);")
set(after "d->UninitializedFloatingWidgets.removeAll(FloatingWidget); // cmake/patch-qtads.cmake\n\td->HiddenFloatingWidgets.removeAll(FloatingWidget);\n\t${before}")
string(FIND "${text}" "${after}" done)
if(done EQUAL -1)
    string(FIND "${text}" "${before}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "patch-qtads : ligne attendue introuvable dans ${file} (version d'ADS changée ?)")
    endif()
    string(REPLACE "${before}" "${after}" text "${text}")
    file(WRITE "${file}" "${text}")
    message(STATUS "patch-qtads : fenêtres supprimées avant l'affichage du gestionnaire oubliées")
endif()
