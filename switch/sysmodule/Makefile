#---------------------------------------------------------------------------------
# lanproxy-nx sysmodule (Atmosphère libstratosphere 1.12.0).
# Built by the top-level `make sysmodule` inside the lanproxy-build Docker image.
#---------------------------------------------------------------------------------
SYSMODULE_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
ATMOSPHERE_LIBS := $(SYSMODULE_DIR)/../../third_party/Atmosphere/libraries
include $(ATMOSPHERE_LIBS)/config/templates/stratosphere.mk

TARGET		:=	lanproxy-nx
BUILD		:=	build
SOURCES		:=	source ../../native/socks
DATA		:=	data
INCLUDES	:=	source ../../native/socks ../../native/ctl
TITLE_ID	:=	4200000000004C50

LANPROXY_BUILD_UNIX ?= $(shell date +%s)
CFLAGS		+=	-DLANPROXY_BUILD_UNIX=$(LANPROXY_BUILD_UNIX) -Wno-error=sign-compare
CXXFLAGS	+=	-DLANPROXY_BUILD_UNIX=$(LANPROXY_BUILD_UNIX)

ifneq ($(BUILD),$(notdir $(CURDIR)))

export OUTPUT	:=	$(CURDIR)/$(TARGET)
export TOPDIR	:=	$(CURDIR)
export VPATH	:=	$(foreach dir,$(SOURCES),$(CURDIR)/$(dir))
export DEPSDIR	:=	$(CURDIR)/$(BUILD)

CFILES		:=	$(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.c)))
CPPFILES	:=	$(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.cpp)))
export LD	:=	$(CXX)
export OFILES	:=	$(CPPFILES:.cpp=.o) $(CFILES:.c=.o)
export INCLUDE	:=	$(foreach dir,$(INCLUDES),-I$(CURDIR)/$(dir)) \
			$(foreach dir,$(LIBDIRS),-I$(dir)/include) \
			$(foreach dir,$(AMS_LIBDIRS),-I$(dir)/include) \
			-I$(CURDIR)/$(BUILD)
export LIBPATHS	:=	$(foreach dir,$(LIBDIRS),-L$(dir)/lib) \
			$(foreach dir,$(AMS_LIBDIRS),-L$(dir)/$(ATMOSPHERE_LIBRARY_DIR)) \
export APP_JSON	:=	$(TOPDIR)/res/app.json

.PHONY: $(BUILD) clean all dist

all: $(BUILD)

$(BUILD):
	@[ -d $@ ] || mkdir -p $@
	@$(MAKE) --no-print-directory -C $(BUILD) -f $(CURDIR)/Makefile

# SD card layout: atmosphere/contents/<tid>/{exefs.nsp,toolbox.json,flags/boot2.flag}
dist: all
	@rm -rf dist && mkdir -p dist/atmosphere/contents/$(TITLE_ID)/flags
	@cp $(TARGET).nsp dist/atmosphere/contents/$(TITLE_ID)/exefs.nsp
	@cp res/toolbox.json dist/atmosphere/contents/$(TITLE_ID)/
	@touch dist/atmosphere/contents/$(TITLE_ID)/flags/boot2.flag
	@echo "staged dist/atmosphere/contents/$(TITLE_ID)"

clean:
	@rm -fr $(BUILD) dist $(TARGET).elf $(TARGET).nso $(TARGET).npdm $(TARGET).nsp $(TARGET).map

else

DEPENDS	:=	$(OFILES:.o=.d)

all	:	$(OUTPUT).nsp
$(OUTPUT).nsp	:	$(OUTPUT).nso $(OUTPUT).npdm
$(OUTPUT).nso	:	$(OUTPUT).elf
$(OUTPUT).elf	:	$(OFILES)
$(OFILES)	:	$(ATMOSPHERE_LIBRARIES_DIR)/libstratosphere/$(ATMOSPHERE_LIBRARY_DIR)/libstratosphere.a

%.npdm	:	$(APP_JSON)
	@npdmtool $< $@
	@echo built ... $(notdir $@)

-include $(DEPENDS)

endif
